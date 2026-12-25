# Changes

This revision fixes misclassifications found in review. The model, feature
extraction, training code, score thresholds, API shape, dependencies, and the
safe redirect look-ahead are unchanged.

## Behaviour changes

| Link | Before | After | Why |
|---|---|---|---|
| `https://mail.google.com/`, `accounts.google.com`, `calendar.google.com` | Suspicious ("User-hosted page") | Safe ("Trusted domain") | First-party Google services were caught by the Google user-content rule, which trusted only the bare `google.com` and `www.` hosts. |
| `https://docs.google.com/...`, `drive.google.com/...` | Suspicious | Suspicious | Unchanged on purpose. Anyone can publish on Docs and Drive. |
| `http://login-secure-verify.s3.amazonaws.com/signin` | Safe (risk 49.5, model score 99.0) | Suspicious ("User-hosted page") | `amazonaws.com` was on the allowlist, so every bucket subdomain got a halved risk score. It is now treated as shared hosting. |
| `https://s3.amazonaws.com/bucket/file.pdf` | Safe | Suspicious (risk 30) | Same cause. Shared-hosting content now gets the user-hosted warning. The model score is 27, so this is a warning, not an alert. |
| `https://apple-pie-recipes.org/` | Dangerous, risk 99.5 | Suspicious, risk at most 74.9 | A brand name alone is not enough for Dangerous. |
| `https://netflix-reviews-blog.com/` | Dangerous, risk 99.5 | Suspicious, risk at most 74.9 | Same as above. |
| `https://secure-paypal-account.com/login` | Dangerous | Dangerous | Unchanged. The link has login or account wording. |

### How the brand rule now works

- A protected brand name on an unrelated domain is **Dangerous** only when the
  link also contains login, payment, or account wording as a whole word
  (`login`, `verify`, `secure`, `account`, `billing`, and similar; see
  `LURE_KEYWORDS` in `src/app.py`), or the phrase `sign-in`.
- Without that wording it is **Suspicious**, under the new rule name
  "BRAND NAME RULE", with a risk score capped at 74.9.

## Left unchanged on purpose

- Model, features, training code, and artifacts.
- Score thresholds and the Safe/Suspicious/Dangerous cut-offs.
- The redirect look-ahead, which still never follows redirects or fetches the final page.
- The API envelope, error codes, and rate limits.
- The expected-failure test on the YouTube raw score. It reflects the model, not the rules.

## Tests

- 13 regression tests in `tests/test_regressions.py`. Ten fail on the previous
  code and pass now. The other three guard behaviour that already worked.
- Full suite on Python 3.12.10 with the pinned requirements: 187 passed, 1 xfailed (before: 174 passed, 1 xfailed).

## Still open (needs a decision or more work)

1. **Lure wording is a judgement call.** The keyword list is a starting point.
   Adjust `LURE_KEYWORDS` to fit what you want to catch.
2. **Shared-hosting content is capped at Suspicious.** A bucket page with
   strong phishing signals (raw score 99) still shows Suspicious, because the
   user-hosted rule is a warning, not a verdict. Escalating it would be a
   threshold change, so it is left for you to decide.
3. **Unfamiliar legitimate sites may be flagged.** The training data takes its
   legitimate examples from popular domains. This is most likely a limitation
   of the model, and it needs a fresh test set of unfamiliar legitimate sites
   to measure.
4. **Evaluation is not reproducible from the repository.** `data/` is
   git-ignored, and `results_v3.json` is missing. The time-based split also has
   the weakness described in the README.
5. **Proxy trust.** `ProxyFix(x_for=1)` is correct only behind exactly one
   proxy, which is how Render runs it. Local deployments should not trust
   `X-Forwarded-For`.

## Additional changes in this branch

These go beyond the original patch and were approved by the owner.

- **Lure words widened.** Added `support`, `help`, `restore`, `recover`, `alert`,
  `notice`, `validate`, `access`, `unusual`, `limited`, `suspended`. A brand in an
  unrelated domain with any of these is now Dangerous, not Suspicious.
- **Google first-party list narrowed.** Removed `translate.google.com`,
  `photos.google.com` and `support.google.com`. Translate serves arbitrary sites,
  and Photos hosts shared albums. Remaining: mail, accounts, calendar, maps, play,
  meet, news.
- **Allowlist vs. high model score (Branch 5a).** An allowlisted host with a raw
  model score of 90 or more is now Suspicious, not Likely Safe. The displayed
  risk is capped at 74.9 to match the label. `ALLOWLIST_OVERRIDE_RAW_SCORE = 90.0`
  is a new rule threshold, separate from the Safe/Suspicious/Dangerous cut-offs.
- **User-hosted page with login wording and high score (Branch 6a).** Dangerous
  when the model score is 90 or more and the link contains login or payment
  wording. The risk shown matches the raw score.
- **Proxy trust.** `ProxyFix` (trusting `X-Forwarded-For`) is applied only when
  `RENDER` or `TRUST_PROXY=1` is set. Render sets `RENDER` automatically.
- **Python pin.** `.python-version` is now the exact `3.12.10`.
- **Model metrics removed from the README.** They could not be reproduced from
  the repository.
- **Layout.** The page width cap in `src/static/styles.css` is 1280px, up from 1120px.

## Known remaining risk

- A Google sign-in link that carries a redirect target to an unknown site, such
  as `accounts.google.com/ServiceLogin?continue=https://…`, is not warned about
  when the model score is low. The first-party exemption applies even when the
  link has a redirect target. A fix would make first-party hosts with a redirect
  parameter user-hosted. Not yet done.
- `SHARED_HOSTING_ROOTS` is defined but not used.
- Amazon S3 hosts are exempt from the brand check, because `amazonaws.com` is
  on the allowlist.
