
# Table of Contents

- [Attack Chain](#attack-chain)
- [Enumeration](#enumeration)
- [Source Code Review](#source-code-review)
- [The Bypass](#the-bypass)
- [Exploitation](#exploitation)
    - [Method 1: URL Shortener](#method-1-url-shortener)
    - [Method 2: Webhook (302 Redirect)](#method-2-webhook-302-redirect)
- [Findings](#findings)
- [Remediation](#remediation)
- [Cleanup](#cleanup)

---

# Attack Chain

```
Web form (`url` parameter) → SSRF vector identified
	 └─► Direct loopback attempts → "Malicious input detected."
		   └─► Source code review (app.py) → /secret restricted to remote_addr == 127.0.0.1
			    └─► SafeURL used as a validator only; fetch done by a separate requests.get(url)
				     └─► setFollowLocationLimit(0) → SafeURL never validates redirects
					      └─► Attacker host returns 302 → Location: http://127.0.0.1:1337/secret
						       └─► requests.get follows the redirect → request originates from 127.0.0.1
							        └─► /secret authorizes the loopback request → flag disclosed
```

# Enumeration

The target exposed a single page asking for a URL to fetch, pointing straight at a server-side request forgery vector.

![Saturn - web default](Images/Saturn%20-%20web%20default.png)

Submitting `http://127.0.0.1` returned `Malicious input detected.`, which revealed that user-supplied URLs were validated server-side before being fetched. The usual direct bypasses were all rejected the same way:

- Alternative IP encodings (decimal `2130706433`, octal, hex)
- `localhost`
- `0.0.0.0`

The `X-Forwarded-For` and `X-Forwarded-Host` headers had no effect either, so the authorization check was not header-based.

# Source Code Review

The challenge shipped its own source. The relevant logic sat in `challenge/app.py`:

```python
@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        url = request.form['url']
        try:
            su = safeurl.SafeURL()
            opt = safeurl.Options()
            opt.enableFollowLocation().setFollowLocationLimit(0)
            su.setOptions(opt)
            su.execute(url)
        except:
            return render_template('index.html', error=f"Malicious input detected.")
        r = requests.get(url)
        return render_template('index.html', result=r.text)
    return render_template('index.html')


@app.route('/secret')
def secret():
    if request.remote_addr == '127.0.0.1':
        flag = ""
        with open('./flag.txt') as f:
            flag = f.readline()
        return render_template('secret.html', SECRET=flag)
    else:
        return render_template('forbidden.html'), 403
```

Two routes mattered:

- `/` took a `url` POST parameter, validated it with SafeURL, then fetched it.
- `/secret` returned the flag only when `request.remote_addr == '127.0.0.1'`, meaning the request had to originate from the application host itself. The whole objective was therefore to make the server issue a request to its own `/secret` endpoint.

The service bound to port `1337` (`app.run(host="0.0.0.0", port=1337)`), so the internal endpoint to reach was `http://127.0.0.1:1337/secret`.

`challenge/requirements.txt` pinned `SafeURL-Python==1.3`, confirming the filtering library :

```
Flask==3.0.0
gunicorn==21.2.0
requests==2.31.0
SafeURL-Python==1.3
Werkzeug==3.0.1
```

# The Bypass

SafeURL resolves the hostname, checks the resulting IP against private and reserved ranges, and pins the connection to that IP. That is why every direct representation of the loopback (encoded IPs, `localhost`, `0.0.0.0`) was blocked. The weakness was not in SafeURL's checks but in how the application used them:

```python
su.execute(url)          # SafeURL validates the submitted URL (raises on blocked targets)
...
r = requests.get(url)    # a separate client fetches the URL and follows redirects by default
```

Two facts combined to defeat the filter:

1. **Validation was decoupled from the fetch.** `safeurl.execute()` was used purely as a gatekeeper. The content was actually retrieved by `requests.get(url)`, an independent HTTP client that opened its own connection and, by default, followed HTTP redirects.
2. **`setFollowLocationLimit(0)`** told SafeURL not to follow redirects, so it only ever validated the _submitted_ URL. It never saw, and therefore never validated, any redirect target.

As a result, a URL pointing at an attacker-controlled host that resolved to a public IP passed SafeURL's check cleanly. `requests.get` then fetched that host, received a `302` with `Location: http://127.0.0.1:1337/secret`, and followed it. The final request to `/secret` came from the application itself (`127.0.0.1`), satisfied the `remote_addr` check, and returned the flag.

# Exploitation

Any service returning a `302` toward `http://127.0.0.1:1337/secret` did the job. Two independent methods were used; a Burp Collaborator redirect (Pro) or a self-hosted redirector behind a tunnel would work the same way.

## Method 1: URL Shortener

A short link was created pointing to `http://127.0.0.1:1337/secret`, then submitted in the input field.

![Saturn - url shortner](Images/Saturn%20-%20url%20shortner.png)

SafeURL validated the shortener's public host, `requests.get` followed the redirect to the loopback endpoint, and the response rendered the flag.

![Saturn - flag](Images/Saturn%20-%20flag.png)

## Method 2: Webhook (302 Redirect)

A webhook/mock service (RequestBin) was configured with a rule returning status `302` and the header `Location: http://127.0.0.1:1337/secret`. The rule was **deployed** (a saved-but-undeployed draft still serves the default `200`), then the webhook URL was submitted.

![Saturn - webhook success](Images/Saturn%20-%20webhook%20success.png)

The redirect was followed server-side and the flag was returned, confirming the same bypass through a second channel.

# Findings

|Finding|Severity|Impact|Remediation|
|---|---|---|---|
|SSRF filter bypass: URL validation decoupled from the fetch, redirect target never validated|Critical|Server-side request to the internal-only `/secret` endpoint, disclosing the flag; any loopback/internal service becomes reachable|Fetch only through the SafeURL-validated, IP-pinned client and never re-fetch the raw user URL with a separate client; disable or re-validate redirects on the fetch|
|Authorization based on source IP (`request.remote_addr == '127.0.0.1'`)|Medium|Loopback origin is treated as an identity, so any SSRF or local request is implicitly trusted with no real authentication|Protect `/secret` with proper authentication/authorization instead of trusting the source address|

# Remediation

|Issue|Recommendation|
|---|---|
|Decoupled validation and fetch|Perform the outbound request through the same validated and pinned client SafeURL returns; do not re-fetch the raw user-supplied URL with an independent client such as `requests`.|
|Redirect following|Disable redirect following on the fetch (`requests.get(url, allow_redirects=False)`). If redirects are genuinely required, validate every hop against the allowlist rather than only the first URL; do not set the SafeURL follow limit to `0` while another client follows freely.|
|Source-IP trust|Replace `remote_addr == '127.0.0.1'` with real authentication for `/secret`; a loopback origin is a network fact, not an identity.|
|Defense in depth|Enforce an egress allowlist and block loopback/link-local at the network layer, treating the URL filter as one layer rather than the only control.|

# Cleanup

|Action|Detail|
|---|---|
|Tear down redirect infrastructure|Delete the short link, the webhook rule, and any redirect server used during exploitation.|
|Target side|No persistence was established on the target; nothing to remove there.|


<div align="center">
  <img src="Images/Saturn%20-%20pwned.png" width="600" alt="Saturn has been Pwned">
</div>
