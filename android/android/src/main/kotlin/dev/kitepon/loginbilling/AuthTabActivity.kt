package dev.kitepon.loginbilling

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.browser.auth.AuthTabIntent
import androidx.browser.customtabs.CustomTabsClient
import androidx.browser.customtabs.CustomTabsIntent
import dev.kitepon.loginbilling.core.AppleTokenSource
import dev.kitepon.loginbilling.core.AppleWeb
import dev.kitepon.loginbilling.core.AuthTabOpener
import dev.kitepon.loginbilling.core.AuthTabResult
import dev.kitepon.loginbilling.core.appleWebTokens
import kotlinx.coroutines.CompletableDeferred
import java.lang.ref.WeakReference
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

/** 1.76: what an Auth Tab's result means: OK is the return (its fragment, unread here), CANCELED the person closing the tab, anything else (verification failed or timed out, 0.31.6) a failure of the opened tab: the sign-in ends, no second tab. */
internal fun authTabResult(resultCode: Int, fragment: String?): AuthTabResult = when (resultCode) {
    Activity.RESULT_OK -> AuthTabResult.Returned(fragment)
    Activity.RESULT_CANCELED -> AuthTabResult.Cancelled
    else -> AuthTabResult.Failed(resultCode)
}

/** 1.78: one Apple sign-in's wait for its Auth Tab: its answer and its screen. */
internal class AuthTabWait {
    val id: String = UUID.randomUUID().toString()
    val result = CompletableDeferred<AuthTabResult>()
    @Volatile var screen: WeakReference<Activity>? = null
}

/** The waits of this process, found by the id the Intent carries (also after a recreation). A process that died holds none, so its result is dropped and the person signs in again. */
internal object AuthTabWaits {
    private val open = ConcurrentHashMap<String, AuthTabWait>()
    private val current = AtomicReference<AuthTabWait?>()

    fun find(id: String?): AuthTabWait? = id?.let(open::get)

    /** Waits for the answer of one new sign-in, whose screen [start] opens. It replaces the current one in one step, and the replaced one ends Cancelled (it never opens a Custom Tab). */
    suspend fun await(start: (id: String) -> Unit): AuthTabResult {
        val wait = AuthTabWait()
        open[wait.id] = wait
        current.getAndSet(wait)?.result?.complete(AuthTabResult.Cancelled)
        try {
            start(wait.id)
            return wait.result.await()
        } finally {
            open.remove(wait.id)
            current.compareAndSet(wait, null)
            wait.screen?.get()?.let { if (!it.isFinishing) it.finish() }
        }
    }

    /** The screen was destroyed. While finishing with no answer yet (a singleTask host opened again clears the tab, and no result arrives) that is a cancel; a recreation keeps waiting. */
    fun destroyed(id: String?, finishing: Boolean) {
        if (finishing) find(id)?.result?.complete(AuthTabResult.Cancelled)
    }
}

private const val ID = "id"
private const val URL = "url"
private const val HOST = "host"
private const val PATH = "path"

/** 1.78: the one Apple source of both Android entry points: the Auth Tab first (1.76), a Custom Tab and the loopback return only without one. */
internal fun androidAppleTokens(
    web: AppleWeb,
    activity: () -> Activity,
    log: (String) -> Unit = {},
    authTab: AuthTabOpener = AuthTabOpener { url, host, path -> openAuthTab(activity(), url, host, path) },
    openBrowser: (String) -> Unit = { url -> CustomTabsIntent.Builder().build().launchUrl(activity(), Uri.parse(url)) },
): AppleTokenSource = appleWebTokens(web, openBrowser, log = log, authTab = authTab)

/**
 * 1.76: opens [url] in Chrome's Auth Tab, ending at https [host][path], through the library's own [AuthTabActivity] (its launcher must be registered before an activity starts, and a
 * product adds no call). [AuthTabResult.Unavailable] at once where the browser has no Auth Tab.
 */
internal suspend fun openAuthTab(context: Context, url: String, host: String, path: String): AuthTabResult {
    val browser = CustomTabsClient.getPackageName(context, null)
    if (browser == null || !CustomTabsClient.isAuthTabSupported(context, browser)) return AuthTabResult.Unavailable
    return AuthTabWaits.await { id ->
        context.startActivity(Intent(context, AuthTabActivity::class.java).putExtra(ID, id).putExtra(URL, url).putExtra(HOST, host).putExtra(PATH, path))
    }
}

/** Transparent and library-owned: registers the Auth Tab launcher in onCreate, opens the tab once, hands the result to its sign-in's wait and ends. Shows nothing of its own. */
class AuthTabActivity : ComponentActivity() {
    private val wait get() = AuthTabWaits.find(intent.getStringExtra(ID))

    private val launcher = AuthTabIntent.registerActivityResultLauncher(this) { r ->
        // Whoever waits ends this screen once, in AuthTabWaits.await's finally; with nobody waiting (the process started again) it ends itself.
        val w = wait
        if (w == null) { if (!isFinishing) finish() } else w.result.complete(authTabResult(r.resultCode, r.resultUri?.encodedFragment))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val w = wait
        // Nobody waits (the process started again, or a newer sign-in replaced this one): nothing to open or to hand the result to.
        if (w == null || w.result.isCompleted) { finish(); return }
        w.screen = WeakReference(this)
        if (savedInstanceState != null) return // recreated while the tab is open: its result comes through the launcher
        val url = intent.getStringExtra(URL); val host = intent.getStringExtra(HOST); val path = intent.getStringExtra(PATH)
        if (url == null || host == null || path == null) { w.result.complete(AuthTabResult.Unavailable); finish(); return }
        AuthTabIntent.Builder().build().launch(launcher, Uri.parse(url), host, path)
    }

    override fun onDestroy() {
        AuthTabWaits.destroyed(intent.getStringExtra(ID), isFinishing)
        super.onDestroy()
    }
}
