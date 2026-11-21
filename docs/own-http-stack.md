# Using your own HTTP stack (contract 1.8)

authorizedRequest is the simple path. If your product needs its own HTTP client, use passHeader and noteResponse around it: custom headers, response headers such as Retry-After, PATCH, binary bodies, answers over 64 KiB, or a cancellable stream with Last-Event-ID.
- passHeader gives the Authorization value only for the configured base origin.
- noteResponse keeps a renewed pass and drops a dead one. Pass the header you sent, so a late answer never overwrites a newer pass.
- Parse the wire error body { error } yourself and hand its code over. Only pass_* codes matter here.
- Contract 1.22: give noteResponse the address the answer finally came from. Your stack follows no redirect (as below), or you pass its final URL (OkHttp response.request.url, fetch res.url).

## Android / JVM: an OkHttp interceptor (example only; the library has no OkHttp dependency)
```kotlin
class LoginBillingInterceptor(private val device: PassSession) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val url = chain.request().url.toString()
        val sent = device.passHeader(url)
        val request = if (sent != null) chain.request().newBuilder().header("Authorization", sent).build() else chain.request()
        // Build the OkHttpClient with followRedirects(false) and followSslRedirects(false); url is then the address that answered.
        val response = chain.proceed(request)
        // Read the error code without consuming the body the app still needs.
        val code = if (response.code == 401) Regex("\"error\":\"(pass_[a-z]+)\"").find(response.peekBody(4096).string())?.groupValues?.get(1) else null
        device.noteResponse(url, response.code, { response.header(it) }, code, sent)
        return response
    }
}
```
PATCH: the JVM core's own authorizedRequest uses HttpURLConnection, which refuses PATCH (Java 17 on Linux as well as Android). Send PATCH through your own stack with passHeader / noteResponse.

## Apple: URLSession
```swift
var request = URLRequest(url: url)
let sent = await client.passHeader(for: url)
if let sent { request.setValue(sent, forHTTPHeaderField: "Authorization") }
let (data, response) = try await URLSession.shared.data(for: request)
if let http = response as? HTTPURLResponse {
    let code = http.statusCode == 401 ? (try? JSONDecoder().decode([String: String].self, from: data))?["error"] : nil
    await client.noteResponse(http, errorCode: code, sent: sent)
}
```

## Desktop JS (web part, bearer mode)
```js
const sent = await web.passHeader(url);
const res = await fetch(url, { headers: sent ? { authorization: sent } : {}, redirect: "manual" }); // url is then the address that answered
const code = res.status === 401 ? (await res.clone().json().catch(() => ({}))).error : undefined;
await web.noteResponse(url, res.status, res.headers, code, sent);
```
In a browser (cookie mode) the cookie travels by itself: passHeader gives nothing and noteResponse does nothing.
