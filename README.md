# Team 20: Keeping Accounts Safe After a Password Is Stolen

CS2413 Information Security, University of New Brunswick, Fall 2026.

A small website with a login page. If someone logs in with a stolen password from an
unusual place or device, the site notices and asks for an extra check before letting
them in.

## How to run it

You only need **Python 3.11 or newer**. Nothing else to install.

**Step 1.** Download the project and go into its folder:

```
git clone https://github.com/AaryanKapoor08/team20.git
cd team20
```

**Step 2.** Start it:

```
python run.py
```

On a Mac, type `python3 run.py` instead.

The first time, this takes about a minute because it installs what the project needs.
When it is ready, the website opens in your browser by itself. If it does not, open
**http://localhost:8000** yourself.

**Step 3.** Log in with one of the accounts below.

**To stop the website,** go back to the terminal and press `Ctrl+C`.
Running `python run.py` again later just starts it again (no reinstall).

## Logins

These are made automatically the first time you run it. They are also shown on the login page.

| Email | Password | What it is |
|---|---|---|
| `admin@example.com` | `admin-demo-pass` | Admin. After logging in, click **Open the security dashboard** (or go to `/admin`). |
| `alice@example.com` | `alice-demo-pass` | Normal user |
| `bob@example.com` | `bob-demo-pass` | Normal user |
| `carol@example.com` | `carol-demo-pass` | Normal user |

The admin dashboard shows every recent login, the risk level it got and why, any blocked
addresses, and whether the security log has been tampered with.

## How to run the tests

The tests need two extra packages (pytest and a chart library). From the project folder:

Windows:
```
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest
```

Mac:
```
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

Run `python run.py` once first, because it creates the `.venv` folder. You should see
`130 passed` after about a minute.

## What the project does

Every login is checked for more than the password. The site looks at where the login comes
from (country and network), which browser and device is used, and how many failed logins are
happening. Then it decides:

| How the login looks | What happens |
|---|---|
| Normal (low risk) | Logs straight in |
| A bit unusual (medium risk) | Must also type a 6-digit code from an authenticator app |
| Very unusual (high risk) | Must use a passkey (fingerprint, face or PIN), or is blocked |

On your own computer every login looks normal, so you will go straight in. To try the extra
checks, log in and turn them on from the home page (authenticator app or passkey). The attack
scripts in section C fake unusual logins so you can see the site react.

Other protections:

- **Passwords are stored scrambled** (Argon2id plus a secret key kept outside the database), so a
  stolen database does not give away the passwords.
- **The authenticator secrets are encrypted** (AES).
- **A login only works on the device it was made on.** A copied login cookie used on another
  computer is rejected.
- **The security log cannot be quietly edited.** Each entry is linked to the one before it, so a
  changed entry is caught.
- **Addresses that act like attackers get blocked**, and the admin page only opens from the
  computer the site runs on.

The secret keys are made on the first run and saved in `keys.json`. That file is never uploaded.

---

# Section A: The website (`app/`)

One file, one job.

| File | What it does |
|---|---|
| `run.py` | Installs everything the first time, then starts the website |
| `app/routes.py` | Login, logout and home pages |
| `app/step_up_routes.py` | Pages to set up and use the authenticator app and passkey |
| `app/admin_routes.py`, `app/dashboard.py` | The admin dashboard |
| `app/config.py` | Settings and the secret keys |
| `app/db.py` | The database (one SQLite file) and the demo accounts |
| `app/passwords.py` | Scrambling and checking passwords |
| `app/client_context.py` | Works out the IP, country, network and browser of a login |
| `app/risk.py` | Gives each login a risk score and level |
| `app/limits.py` | Limits on failed logins and account lockout |
| `app/totp.py` | The 6-digit authenticator codes |
| `app/passkeys.py` | Passkeys |
| `app/sessions.py` | Keeping a login tied to one device |
| `app/audit_log.py` | The linked security log |
| `app/firewall.py` | Blocked addresses and who may open the admin page |
| `app/csrf.py` | Protects every form from being sent by another website |
| `app/templates/`, `app/static/` | The web pages and their style |

---

# Section B: Test setup

All experiments ran on one laptop: Windows 11, AMD Ryzen 7 8845HS, Python 3.11.

- Passwords: Argon2id with default settings (compared against MD5, SHA-256 and bcrypt in E1).
- Risk levels: medium at a score of 3, high at 7, address blocked at 12 (in `app/config.py`).
- E1 uses a 4000-word practice wordlist. E3 uses 6000 made-up honest logins from 1000 users.
- The experiments use fixed inputs, so running them again gives the same numbers.

---

# Section C: Attacks and experiments

## Attack scripts (`attacks/`)

Five scripts that pretend to be attackers. They only work against your own computer.

| Script | The attacker |
|---|---|
| `naive_botnet.py` | Tries leaked passwords from many fake addresses |
| `vpn_attacker.py` | Has the right password but a different network and browser |
| `targeted_attacker.py` | Copies the victim's location and browser, and has a phished code |
| `infostealer.py` | Has the password and a stolen login cookie |
| `lockout_abuser.py` | Fails logins on purpose to lock real users out |

To run one, start the website in "lab mode" (this lets the scripts fake where they come from),
then run a script in a second terminal:

```
python run.py --lab
python attacks/vpn_attacker.py
```

## Experiments (`experiments/`)

One command runs all seven experiments and redraws the charts in `results/`.

1. Stop the website if it is running (`Ctrl+C`). The experiments start their own copy.
2. Install the extra packages, if you have not already (see "How to run the tests").
3. Run:
   - Windows: `.venv\Scripts\python experiments\run_experiments.py`
   - Mac: `.venv/bin/python experiments/run_experiments.py`

It takes about 75 seconds. Every line should say `ok`, except
`E1 ... skipped (no hashcat)`, which is normal: hashcat is an optional outside tool, and the
saved E1 results are kept.

| # | Question |
|---|---|
| E1 | How fast can stolen passwords be cracked with each storage method? |
| E2 | Which attackers get in, with and without the risk check? |
| E3 | How often are honest users asked for an extra check by mistake? |
| E4 | Does tying a login to the device stop a stolen cookie? |
| E5 | Can an attacker lock real users out? |
| E6 | Is editing the security log caught? |
| E7 | Do passkeys stop an attacker who phished a code? |

---

# Section D: Results

The data and charts are in `results/`.

**E1. Slow password storage resists cracking.**
Guesses per second: MD5 about 591,000, SHA-256 about 488,000, bcrypt about 3.4, Argon2id about
13.5. MD5 and SHA-256 gave up every weak password; bcrypt and Argon2id gave up none.

![E1](results/e1_hash_cracking.png)

**E2. The risk check stops a stolen password from a new place.**

| Attacker | Password only | With risk check |
|---|---|---|
| naive_botnet | blocked | blocked |
| vpn_attacker | gets in | blocked |
| targeted_attacker | gets in | gets in |

The targeted attacker copies everything about the victim, so it looks normal. Only a passkey
stops that (E7).

![E2](results/e2_attacker_detection.png)

**E3. The cost to honest users.** At our setting (score 3), about 1 in 20 honest logins
(4.6%) is asked for an extra check. A higher setting asks fewer users but catches fewer attackers.

![E3](results/e3_false_positives.png)

**E4. A stolen cookie fails on another device** when device binding is on, and works when it is off.

![E4](results/e4_stolen_session.png)

**E5. Lockout abuse.** With plain lockout, an attacker can lock the real owner out. With the
risk check, the owner still gets in with a 6-digit code.

![E5](results/e5_lockout_abuse.png)

**E6. Log tampering is caught.** After row 5 of the log was edited by hand, the check pointed to
exactly row 5.

![E6](results/e6_log_tampering.png)

**E7. Passkeys cannot be phished.** A phished 6-digit code still works for the attacker. A passkey
made on a fake site is refused, because a passkey only works on the real site's address.

![E7](results/e7_phishing_relay.png)

**Limits.** An attacker who copies the victim's whole setup is not caught by the risk score (only
a passkey stops them). The log catches edited entries but not deleted newest ones. E1 and E3 use
practice data instead of real leaked passwords and real login records.

---

## Optional: Docker

If you have Docker, `docker compose up` runs the same website behind Nginx (an extra firewall).
Open http://localhost:8000 as before. This is optional; `python run.py` is the main way.

All attacks in this project only target our own website on our own computers.
