package dev.kitepon.loginbilling

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.browser.auth.AuthTabIntent
import androidx.browser.customtabs.CustomTabsClient
import dev.kitepon.loginbilling.core.AuthTabResult
import kotlinx.coroutines.CompletableDeferred
import java.lang.ref.WeakReference

/** 1.76: what an Auth Tab's result means: OK is the return (its fragment, unread here), CANCELED the person closing the tab, anything else (verification failed or timed out, 0.31.6) a failure of the opened tab: the sign-in ends, no second tab. */
internal fun authTabResult(resultCode: Int, fragment: String?): AuthTabResult = when (resultCode) {
    Activity.RESULT_OK -> AuthTabResult.Returned(fragment)
    Activity.RESULT_CANCELED -> AuthTabResult.Cancelled
    else -> AuthTabResult.Failed(resultCode)
}

/** The one Apple sign-in waiting for its Auth Tab in this process; a result with none waiting (the process died while the person was away) is dropped, so the person signs in again. */
private object AuthTabWait {
    @Volatile var pending: CompletableDeferred<AuthTabResult>? = null
    @Volatile var screen: WeakReference<Activity>? = null
}

private const val URL = "url"
private const val HOST = "host"
private const val PATH = "path"

/**
 * 1.76: opens [url] in Chrome's Auth Tab, ending at https [host][path], through the library's own [AuthTabActivity] (its launcher must be registered before an activity starts, and a
 * product adds no call). [AuthTabResult.Unavailable] at once where the browser has no Auth Tab.
 */
internal suspend fun openAuthTab(context: Context, url: String, host: String, path: String): AuthTabResult {
    val browser = CustomTabsClient.getPackageName(context, null)
    if (browser == null || !CustomTabsClient.isAuthTabSupported(context, browser)) return AuthTabResult.Unavailable
    val wait = CompletableDeferred<AuthTabResult>()
    AuthTabWait.pending?.complete(AuthTabResult.Unavailable)
    AuthTabWait.pending = wait
    context.startActivity(Intent(context, AuthTabActivity::class.java).putExtra(URL, url).putExtra(HOST, host).putExtra(PATH, path))
    try { return wait.await() } finally {
        if (AuthTabWait.pending === wait) AuthTabWait.pending = null
        AuthTabWait.screen?.get()?.let { if (!it.isFinishing) it.finish() }
    }
}

/** Transparent and library-owned: registers the Auth Tab launcher in onCreate, opens the tab once, hands the result to [openAuthTab] and ends. Shows nothing of its own. */
class AuthTabActivity : ComponentActivity() {
    private val launcher = AuthTabIntent.registerActivityResultLauncher(this) { r ->
        // Whoever waits ends this screen once, in openAuthTab's finally; with nobody waiting (the process started again) it ends itself.
        val wait = AuthTabWait.pending
        if (wait == null) { if (!isFinishing) finish() } else wait.complete(authTabResult(r.resultCode, r.resultUri?.encodedFragment))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AuthTabWait.screen = WeakReference(this)
        // Nobody waits (the process started again while the person was away): nothing to open or to hand the result to.
        if (AuthTabWait.pending == null) { finish(); return }
        if (savedInstanceState != null) return // recreated while the tab is open: its result comes through the launcher
        val url = intent.getStringExtra(URL); val host = intent.getStringExtra(HOST); val path = intent.getStringExtra(PATH)
        if (url == null || host == null || path == null) { AuthTabWait.pending?.complete(AuthTabResult.Unavailable); finish(); return }
        AuthTabIntent.Builder().build().launch(launcher, Uri.parse(url), host, path)
    }
}
