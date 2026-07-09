"""Server configuration for the lab bank at bank.lab.

This is the ONE file the defensive "patch" exercise (module 07) asks you to edit.
Everything else in the lab reads these switches: the server uses them to decide
whether to speak TLS and how to mark its cookies; the victim uses SCHEME to decide
whether to connect over http:// or https://.

Ships intentionally insecure. Your job in the patch exercise is to close the hole
your own sniffer just walked through — without breaking the site.
"""

# How the server speaks. "http" is plaintext (anyone on the segment can read it).
# "https" wraps every byte in TLS, so a passive sniffer sees only ciphertext.
SCHEME = "http"

# Cookie hardening. `Secure` stops the browser sending the session cookie over
# plaintext http at all; `HttpOnly` hides it from page JavaScript (defense in
# depth against cookie theft via XSS — a later module).
COOKIE_SECURE = False
COOKIE_HTTPONLY = False
