# AutoLogin Chrome Extension

A Chrome extension for manually triggering login flows on sites that require frequent re-authentication. Supports username/password, TOTP (2FA), and multi-page login flows.

---

## Installation

1. Clone or download this repo
2. Open Chrome → `chrome://extensions`
3. Enable **Developer mode** (top right)
4. Click **Load unpacked** → select this folder

---

## Usage

1. Navigate to the site you want to configure
2. Click the **AutoLogin** extension icon
3. Fill in your credentials and save
4. When you're on a login page, click **▶ Login Now**, or press **Alt+Shift+L**

### Keyboard shortcut

**Alt+Shift+L** triggers AutoLogin on the current tab without opening the popup. It uses the saved config for the tab's domain. To change the key, go to `chrome://extensions/shortcuts`.

---

## Configuration Fields

| Field | Description |
|---|---|
| **Config key** | Domain that identifies this config. Supports wildcards (`*.yourcompany.io`), pipe-separated multi-domain (`portal-qa.yourcompany.io\|portal-idp.yourcompany.io`) and non-standard ports (`localhost:32766`) |
| **Username / Email** | Your login username or email |
| **Password** | Your password |
| **TOTP Secret** | Base32 TOTP secret key for 2FA (e.g. from your authenticator app) |

---

## Advanced: Multi-page Login Steps

Some sites spread login across multiple pages (e.g. SSO portals). Use the **Multi-page login steps** textarea to define a step per line:

```
urlPattern | action | optionalParam
```

### Actions

| Action | Description |
|---|---|
| `clickLink` | Click an anchor whose text or href contains the param. Falls back to autoDetect if not found. |
| `fillEmail` | Fill the email/username field and submit. Also fills password if it's present on the same page. |
| `fillEmailPassword` | Fill both email/username and password, then submit. |
| `fillOTP` | Fill the TOTP/OTP field and submit. |
| `autoDetect` | Inspect the page and automatically pick the right action (password → fillEmailPassword, OTP → fillOTP, email-only → fillEmail). |

### How a step is chosen

- Each line's `urlPattern` is a plain substring match against the tab's **current** URL. This is the live URL when you trigger, even if the popup was opened on an earlier page.
- The **first** matching line wins, so put more specific patterns first.
- If no line matches, the default flow runs: it fills username, then password, then OTP. On a page that has **only** an OTP field, the default flow types your username into it. If your OTP page has the same URL as the password page (common on SSO and AWS), add an `autoDetect` step for that URL.

### Example

```
SLO?execution= | clickLink | here
/login | fillEmail
SSO?execution= | autoDetect
```

- **SLO page** (post-logout): clicks the "here" link to return to login. If the link isn't found, falls back to autoDetect.
- **/login page**: fills the email field (and password too if visible on same page).
- **SSO page**: detects what's on the page — fills email+password, or OTP, depending on which step you're at.

### Config key for multi-domain flows

If your login flow spans two different domains (e.g. the portal is on one domain and the IDP is on another), use a pipe-separated config key:

```
portal-qa.yourcompany.io|portal-idp.yourcompany.io
```

Both domains will load the same config and login steps.

---

## Advanced: Custom CSS Selectors

If the auto-detection doesn't find the right fields, you can pin exact CSS selectors under **Advanced selectors**:

| Field | Example |
|---|---|
| Username selector | `input[name="j_username"]` |
| Password selector | `input[name="j_password"]` |
| TOTP selector | `input[name="otp"]` |
| Submit button selector | `#signin_button` |

Leave blank to use auto-detection.

### How the submit button is picked

Without a submit selector, or when the selector matches nothing on the current page, the extension picks the button in this order:

1. A visible submit button whose label starts with *sign in, log in, verify, continue, next, submit, proceed* or *confirm*
2. Any visible button with such a label
3. The first visible submit button
4. The first submit button on the page

This avoids clicking unrelated submit buttons such as AWS's "Provide feedback". If it still picks the wrong one, set the **Submit button selector**.

### Finding a selector

Right-click the field → **Inspect**. Prefer the element's `id` (`#mfaCode`) or `name` (`input[name="tokencode"]`).

---

## Example configs

| Site | Config key | TOTP selector | Login steps |
|---|---|---|---|
| Hetzner | `accounts.hetzner.com` | `#_auth_code` | `/2fa \| fillOTP` |
| GitLab | `gitlab.com` | `#user_otp_attempt` | `/users/sign_in \| autoDetect` |
| AWS console (IAM user) | `*.signin.aws.amazon.com` | `#mfaCode` | `/oauth \| autoDetect` |

**AWS notes:**
- The wildcard key covers every regional sign-in host, such as `eu-north-1.signin.aws.amazon.com`.
- Set the username selector to `#username` and the password selector to `#password`.
- The extension doesn't fill **Account ID**. Tick "Remember this account" once, or start from `https://<account-id-or-alias>.signin.aws.amazon.com/console`.

---

## TOTP Tab

The **TOTP** tab lets you preview your live 2FA code with a countdown timer — useful for manually copying codes.

---

## Sites Tab

The **Sites** tab lists all saved configs. Click the trash icon to delete a config.

### Export / Import

Under **Backup** on the Sites tab:

- **Export** downloads every saved config as one JSON file.
  - By default, secrets are left out: a saved password becomes `"pass"` and a saved TOTP secret becomes `"totpkey"`.
  - Turn on **Include secrets** to export the real values. Anyone who has that file can log in as you, so store it carefully.
- **Import** loads a file made by Export and **adds** its sites to the ones you have. Sites not in the file are kept, so you can edit the JSON down to just the sites you want to share or restore.
  - A site with the same config key is replaced. You're asked to confirm first, and the dialog lists those sites.
  - A `"pass"` / `"totpkey"` placeholder keeps the secret already saved for that config key. If there is none, the placeholder is stored and the site shows **⚠ secrets needed** with a yellow dot. Open that site and enter the real password and TOTP secret.

---

## Notes

- Input fields are filled by simulating real keyboard events (keydown/keypress/input/keyup per character) to ensure sites that watch for keyboard activity enable their submit buttons correctly.
- No data leaves your browser. Everything is stored in `chrome.storage.local`.
