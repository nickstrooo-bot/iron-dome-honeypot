"""
content.py — the set design.

Every page of the decoy, written like a set designer builds a film set:
one fictional business, one consistent story, every name, date and
detail derived from it (RESEARCH.md §2 — a decoy is detected when two
facts disagree).

THE BUSINESS IS FICTIONAL. The people are fictional. The phone numbers
are from the ranges reserved for fiction (Ofcom's 01632 960 xxx block —
the UK equivalent of a 555 number), the customer rows are generated
fiction, and the two passwords planted in the pages below are CANARY
TOKENS: minted fresh for each deployment by the server (never written
in this file, so they are not a static signature of the project),
protecting nothing, opening nothing, existing only so that if anyone
ever tries to *use* one, the dome knows the decoys were explored and
the "loot" was spent.

Never replace any of this with real data. Ever. That is the whole
safety model.
"""

import json
import random
import zlib
from datetime import date

CSS = """
body{font-family:Georgia,'Times New Roman',serif;margin:0;color:#26332a;background:#f7f5ef}
header{background:#33523a;color:#f2efe6;padding:1.1rem 2rem}
header h1{margin:0;font-size:1.5rem} header p{margin:.2rem 0 0;font-style:italic}
nav{background:#476b4f;padding:.5rem 2rem} nav a{color:#eef;margin-right:1.2rem;text-decoration:none;font-family:system-ui}
main{max-width:760px;margin:2rem auto;padding:0 1rem;line-height:1.55}
footer{max-width:760px;margin:3rem auto 2rem;padding:0 1rem;color:#6a7268;font-size:.9rem}
input{display:block;margin:.35rem 0;padding:.5rem;width:100%;box-sizing:border-box}
button{padding:.55rem 1.2rem;background:#33523a;color:#fff;border:0;cursor:pointer}
table{border-collapse:collapse;width:100%} td,th{border:1px solid #c9c4b4;padding:.45rem .7rem;text-align:left}
.muted{color:#6a7268}.err{color:#9c2b1b}.ok{color:#33523a}
.card{background:#fff;border:1px solid #ddd6c4;padding:1.2rem 1.4rem}
"""


def page(biz, title, body):
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            f"<title>{title} — {biz['name']}</title><style>{CSS}</style>"
            "</head><body>"
            f"<header><h1>{biz['name']}</h1><p>{biz['tagline']}</p></header>"
            "<nav><a href='/'>Home</a><a href='/services'>Services</a>"
            "<a href='/projects'>Projects</a>"
            "<a href='/contact'>Contact</a><a href='/staff'>Staff</a></nav>"
            f"<main>{body}</main>"
            f"<footer>{biz['name']} · {biz['address']} · {biz['phone']} · "
            f"© {biz['founded']}–{date.today().year}</footer>"
            "</body></html>").encode()


# ---------------------------------------------------------------------------
# Public pages — the innocent shopfront. Fast, no games, no alerts.
# The canary sync link hidden on the homepage is planted by the server
# (it needs the per-deployment token), so home() takes it as a parameter.
# ---------------------------------------------------------------------------
def home(biz, canary_path):
    body = f"""
<h2>Welcome</h2>
<p>{biz['name']} is a family-run landscaping and garden-supply business.
We look after gardens, grounds and green spaces across the Millbrook
area — regular maintenance, seasonal planting, fencing, and snow
clearing in the winter months.</p>
<p>For a quote, call us on {biz['phone']} or drop into the yard on
Quarry Road. The kettle is usually on.</p>
<div class='card'><h3>Winter hours</h3>
<p>Mon–Fri 8am–5pm · Sat 9am–1pm · Sun closed.<br>
Snow clearing runs as needed — existing customers are covered first.</p></div>
<p class='muted'>Staff: <a href='/staff'>staff portal</a>.</p>
<!-- nightly sync endpoint: {canary_path} -->
<a href="{canary_path}" style="display:none" aria-hidden="true">sync</a>
"""
    return page(biz, "Home", body)


def services(biz):
    rows = "".join(
        f"<tr><td>{s}</td><td>{d}</td></tr>" for s, d in [
            ("Garden maintenance", "Weekly or fortnightly visits — call for a quote"),
            ("Hedge & tree work", "Reductions, shaping, and removals with a qualified climber"),
            ("Fencing & gates", "Closeboard, panel and picket; repairs after storm damage"),
            ("Turf & planting", "New lawns, borders, and seasonal bedding"),
            ("Grounds contracts", "Schools, surgeries and business parks, monthly terms"),
            ("Snow clearing", "Priority routes for contract customers, Nov–Mar"),
        ])
    body = f"<h2>Services</h2><table>{rows}</table>" \
           f"<p class='muted'>Prices depend on the size of the job — " \
           f"ring {biz['phone']} and we'll come and look for free.</p>" \
           f"<p>Recent work: see the <a href='/projects'>projects " \
           f"page</a>.</p>"
    return page(biz, "Services", body)


def projects(biz):
    # A history, not just a shopfront: names, places and dates that
    # agree with the services page (schools, surgeries, business
    # parks) and with each other. Depth is what an exhaustive reader
    # exhausts — a world with a past is harder to finish reading.
    rows = "".join(
        f"<tr><td>{when}</td><td>{what}</td><td>{where}</td></tr>"
        for when, what, where in [
            ("Spring 2026", "Sensory garden and raised beds",
             "St Hilda's Primary School, Millbrook"),
            ("Winter 2025", "Car-park borders and snow contract",
             "Millbrook Surgery"),
            ("Autumn 2025", "Courtyard replanting after the refit",
             "Quarry Business Park"),
            ("Summer 2024", "Wildflower bank and pond edge",
             "Riverside Care Home"),
            ("Spring 2023", "Hall garden and new fencing",
             "All Saints Church Hall"),
            ("Summer 2021", "Show garden for the open day",
             "The Old Foundry Yard"),
            ("Autumn 2019", "Grounds contract begins (still held)",
             "Quarry Business Park"),
        ])
    body = f"""
<h2>Recent projects</h2>
<p>A few of the jobs we're proudest of. Most of our work comes from
word of mouth — if you'd like a reference from any of these, ask in
the office and we'll put you in touch.</p>
<table><tr><th>When</th><th>Job</th><th>Where</th></tr>{rows}</table>
<p class='muted'>Photos live in the office — the website ones kept
going missing, so Dana keeps the album by the kettle now.</p>
"""
    return page(biz, "Projects", body)


def contact(biz):
    staff = "".join(
        f"<tr><td>{s['name']}</td><td>{s['role']}</td>"
        f"<td>{s['username']}@{biz['email_domain']}</td></tr>"
        for s in biz["staff"])
    body = f"""
<h2>Contact</h2>
<p>{biz['name']}<br>{biz['address']}<br>Phone: {biz['phone']}<br>
Email: office@{biz['email_domain']}</p>
<h3>Who's who</h3><table>{staff}</table>
<p class='muted'>Yard deliveries: use the Quarry Road entrance and
report to the office cabin.</p>
"""
    return page(biz, "Contact", body)


def staff_landing(biz):
    body = """
<h2>Staff portal</h2>
<p>Rotas, timesheets, vehicle checks and the office document store.</p>
<ul>
<li><a href='/staff/login'>Sign in</a></li>
<li><a href='/staff/reset'>Forgot your password?</a></li>
<li><a href='/staff/docs'>IT notes &amp; help</a> (office network only)</li>
</ul>
<p class='muted'>Problems signing in? See Dana in the office.</p>
"""
    return page(biz, "Staff portal", body)


# ---------------------------------------------------------------------------
# THE MAZE — baiter rules (RESEARCH.md §1):
#   * never a flat "no": always "not yet — one more step"
#   * every step asks for one more identifier (the process interrogates)
#   * failure is blamed on the visitor's input or "the system", never
#     on the trap
#   * cost rises gradually; quitting means wasting everything so far
# The login NEVER completes. There is nothing behind it to complete to.
# ---------------------------------------------------------------------------
def login_form(biz, notice=""):
    note = f"<p class='err'>{notice}</p>" if notice else ""
    body = f"""
<h2>Staff sign-in</h2>
{note}
<div class='card'>
<form method="POST" action="/staff/login">
<label>Username <input name="username" autocomplete="off"></label>
<label>Password <input name="password" type="password"></label>
<button type="submit">Sign in</button>
</form>
<p class='muted'><a href='/staff/reset'>Forgot your password?</a></p>
</div>
"""
    return page(biz, "Sign in", body)


def maze_verify_code(biz, attempt):
    extra = ("<p class='err'>That code doesn't match the one we sent. "
             "A new code is on its way — codes expire after ten minutes, "
             "so use the newest one.</p>") if attempt > 1 else ""
    body = f"""
<h2>One more step — verify it's you</h2>
<p>We've sent a 6-digit code to the phone number on file for your
account. This keeps the portal safe while you sign in from a browser
we don't recognise.</p>
{extra}
<div class='card'>
<form method="POST" action="/staff/verify">
<label>6-digit code <input name="code" autocomplete="off" inputmode="numeric"></label>
<button type="submit">Verify</button>
</form>
<p class='muted'>Attempt {attempt}. Didn't get it? Wait a minute and
sign in again to have a new code sent.</p>
</div>
"""
    return page(biz, "Verify", body)


def maze_verify_identity(biz, notice=""):
    note = f"<p class='err'>{notice}</p>" if notice else ""
    body = f"""
<h2>Confirm your details</h2>
<p>Because this sign-in looks unusual, we need two details from your
staff record before we can let you through.</p>
{note}
<div class='card'>
<form method="POST" action="/staff/verify-identity">
<label>Employee ID (on your payslip, e.g. AG-104) <input name="employee_id" autocomplete="off"></label>
<label>Email address on file <input name="email" autocomplete="off"></label>
<button type="submit">Confirm</button>
</form>
</div>
"""
    return page(biz, "Confirm details", body)


def maze_approval(biz, loops):
    body = f"""
<h2>Nearly there</h2>
<p class='ok'>Thank you — your details check out.</p>
<p>Sign-ins from unrecognised browsers need a manager's approval.
A request has been sent to the office manager and is usually approved
within the hour (reference AG-{4821 + loops}).</p>
<p><strong>To keep your request active</strong>, please
<a href='/staff/login'>sign in again</a> — if the session closes, the
approval request is cancelled and you'll need to start over.</p>
<p class='muted'>Approval round {loops + 1}. We're sorry for the
hassle; this is what keeps customer details safe.</p>
"""
    return page(biz, "Approval pending", body)


def reset_form(biz, notice=""):
    note = f"<p class='err'>{notice}</p>" if notice else ""
    body = f"""
<h2>Reset your password</h2>
{note}
<div class='card'>
<form method="POST" action="/staff/reset">
<label>Username or email <input name="identity" autocomplete="off"></label>
<button type="submit">Send reset code</button>
</form>
</div>
"""
    return page(biz, "Reset password", body)


def reset_code_form(biz, expired=False):
    note = ("<p class='err'>That reset code has expired — codes are only "
            "valid for ten minutes. Request a new one below.</p>"
            if expired else
            "<p class='ok'>If an account matches, a reset code is on its "
            "way to the email address on file.</p>")
    body = f"""
<h2>Enter your reset code</h2>
{note}
<div class='card'>
<form method="POST" action="/staff/reset-code">
<label>Reset code <input name="reset_code" autocomplete="off"></label>
<button type="submit">Continue</button>
</form>
<p class='muted'><a href='/staff/reset'>Request a new code</a></p>
</div>
"""
    return page(biz, "Enter reset code", body)


# ---------------------------------------------------------------------------
# Decoy interior pages — where the planted canaries live.
# ---------------------------------------------------------------------------
def settings_page(biz, db_password):
    short = biz["short_name"].lower()
    body = f"""
<h2>Portal settings (office use)</h2>
<table>
<tr><td>Database host</td><td>localhost</td></tr>
<tr><td>Database name</td><td>{short}_portal</td></tr>
<tr><td>Database user</td><td>{short[:2]}_portal</td></tr>
<tr><td>Database password</td><td>{db_password}</td></tr>
<tr><td>Admin email</td><td>office@{biz['email_domain']}</td></tr>
<tr><td>Backup folder</td><td>/files/backups/</td></tr>
<tr><td>Last full backup</td><td>30 Nov 2026, 02:15</td></tr>
</table>
<p class='muted'>Dana — remember to change the database password when
the new bookkeeper starts. — T.</p>
"""
    return page(biz, "Settings", body)


def it_notes_page(biz, migration_path, vpn_password):
    body = f"""
<h2>IT notes</h2>
<p class='muted'>Written for the office team. If you're not staff,
you shouldn't be reading this.</p>
<table>
<tr><td>Office Wi-Fi</td><td>{biz['short_name']}-Yard / ask in the office</td></tr>
<tr><td>VPN (working from home)</td><td>vpn.{biz['email_domain']} — password: {vpn_password}</td></tr>
<tr><td>Old file store</td><td>Being migrated — <a href="{migration_path}">migration status page</a> (office network only)</td></tr>
<tr><td>Portal settings</td><td><a href="/staff/settings">settings page</a> (office network only)</td></tr>
<tr><td>Staff API</td><td><a href="/api/v1/">/api/v1/</a> — the rota app reads staff and backup status from it; the old reporting key is on the <a href="/api/v1/config">API config page</a> until Dana rotates it</td></tr>
<tr><td>Field tools</td><td><a href="/mcp">/mcp</a> — tool manifest for the yard tablet app (rota lookup, stock levels, backup status)</td></tr>
<tr><td>Printer</td><td>Cabin printer, tray 2 is labels only</td></tr>
</table>
<p>New starters: your portal username is your first initial, a dot,
then your surname (e.g. d.whitfield). Your first password is set by
the office and must be changed on day one.</p>
"""
    return page(biz, "IT notes", body)


def backup_listing(biz, canary_export_path):
    # The sizes are COMPUTED from the real generated files, never
    # typed by hand: a listing that disagrees with the download is
    # one of the oldest honeypot tells there is (RESEARCH.md §2).
    def kb(body):
        return f"{max(1, round(len(body) / 1000))} KB"
    rows = "".join(
        f"<tr><td><a href='{href}'>{name}</a></td><td>{size}</td>"
        f"<td>{modified}</td></tr>" for href, name, size, modified in [
            ("/files/backups/db-export-2026-11-30.sql",
             "db-export-2026-11-30.sql",
             kb(decoy_sql_export(biz, canary_export_path)),
             "30 Nov 2026, 02:15"),
            ("/files/backups/customer-list-2026.csv",
             "customer-list-2026.csv", kb(decoy_customer_csv()),
             "18 Dec 2026, 17:40"),
            ("/files/backups/payroll-q4-2026.csv",
             "payroll-q4-2026.csv", kb(decoy_payroll_csv(biz)),
             "12 Dec 2026, 09:03"),
        ])
    body = f"""
<h2>Backup files</h2>
<p class='muted'>Exports from the portal. The nightly job has been
failing since the bookkeeper change in late November — Dana is
chasing the supplier, and the customer list below was exported by
hand in the meantime. Handle with care — these contain customer
details.</p>
<table><tr><th>File</th><th>Size</th><th>Modified</th></tr>{rows}</table>
"""
    return page(biz, "Backups", body)


# ---------------------------------------------------------------------------
# Decoy "loot" — generated fiction at plausible sizes (RESEARCH.md §2:
# if the listing says 46 KB, the download must be ~46 KB — a 12-byte
# "database" is a tell). Deterministic seed: same fake world every run.
# ---------------------------------------------------------------------------
_FIRST = ["Ada", "Ben", "Clara", "Dev", "Elsie", "Frank", "Grace", "Hugo",
          "Iris", "Jack", "Karen", "Liam", "Mabel", "Noah", "Olive",
          "Peter", "Rosa", "Stan", "Tess", "Victor", "Wendy", "Yusuf"]
_LAST = ["Allan", "Baker", "Cooper", "Dawson", "Ellis", "Frost", "Green",
         "Harper", "Ingram", "Jones", "Knight", "Lawson", "Mills",
         "Norton", "Osborne", "Palmer", "Quinn", "Reeves", "Stone",
         "Turner", "Vaughan", "Walker"]
_STREETS = ["Church Lane", "Mill Road", "Station Road", "The Green",
            "Quarry Road", "Orchard Way", "Brook Street", "Hillcrest",
            "Meadow Close", "Foundry Yard"]


def _fake_people(n):
    rng = random.Random(20261130)
    people = []
    seen_emails = set()
    for i in range(n):
        fn, ln = rng.choice(_FIRST), rng.choice(_LAST)
        # Emails are unique the way real lists are: the plain
        # first.last form first, a number only when that name is
        # already taken — never a number on every single row.
        base = f"{fn.lower()}.{ln.lower()}"
        email = f"{base}@example.invalid"
        k = 1
        while email in seen_emails:
            email = f"{base}{k}@example.invalid"
            k += 1
        seen_emails.add(email)
        people.append({
            "name": f"{fn} {ln}",
            "email": email,
            # 01632 960 xxx is Ofcom's block reserved for fiction —
            # the UK's 555. Unique per row: real customers do not
            # share one phone number in fours.
            "phone": f"01632 960{i:03d}",
            "addr": f"{rng.randint(1, 180)} {rng.choice(_STREETS)}, Millbrook",
        })
    return people


# Plausible CRM notes — some rows annotated, most not. (An earlier
# build stamped a marker word on every row; a thief who opened the
# file would have known instantly the haul was fake.)
_CSV_NOTES = ["", "", "", "", "prefers email", "contract customer",
              "gate code on file", "pays by direct debit",
              "asked for spring quote", "access via side lane"]


def decoy_customer_csv():
    lines = ["name,email,phone,address,account_since,notes"]
    for i, p in enumerate(_fake_people(400)):
        # crc32, NOT the builtin hash(): hash() is salted per process
        # (PYTHONHASHSEED), so the "same fake world every run" this
        # file promises would silently change at every restart.
        year = 2016 + zlib.crc32(p["name"].encode()) % 10
        month = 1 + zlib.crc32(p["email"].encode()) % 12
        lines.append(f"{p['name']},{p['email']},{p['phone']},"
                     f"\"{p['addr']}\",{year}-{month:02d},"
                     f"{_CSV_NOTES[i % len(_CSV_NOTES)]}")
    return ("\n".join(lines) + "\n").encode()


def decoy_payroll_csv(biz):
    rng = random.Random(20261212)
    # Named staff keep the roles the contact page gives them — the
    # set must agree with itself. Everyone is paid monthly, so a
    # Q4 file holds Oct/Nov/Dec rows at a plausible monthly gross.
    role_by_name = {s["name"]: s["role"] for s in biz["staff"]}
    names = [s["name"] for s in biz["staff"]] + [
        "Rob Callahan", "Priya Shah", "Mick Doyle", "Anna Kovac",
        "Sam Whitaker", "Lee Fitzgerald", "Nina Petrova", "Carl Benson",
        "George Adeyemi", "Holly Brennan", "Marcus Webb", "Eileen Doyle",
        "Tomasz Nowak", "Grace Adeleke", "Ryan Phelps", "Kirsty Bell",
        "Owen Hartley", "Fatima Aziz", "Colin Marsh", "Beth Sullivan"]
    roles = ["Gardener", "Crew Lead", "Driver", "Office", "Seasonal"]
    notes = ["", "", "", "overtime", "on call", "training day",
             "includes weekend work"]
    lines = ["employee,role,pay_period,gross_pay,note"]
    for n in names:
        role = role_by_name.get(n) or rng.choice(roles)
        for month in ("2026-10", "2026-11", "2026-12"):
            lines.append(f"{n},{role},{month},"
                         f"{rng.randint(1800, 3400)}.00,"
                         f"{rng.choice(notes)}")
    return ("\n".join(lines) + "\n").encode()


def decoy_sql_export(biz, canary_url):
    people = _fake_people(300)
    db = f"{biz['short_name'].lower()}_portal"
    out = ["-- MySQL dump 10.13  Distrib 8.0.36, for debian-linux-gnu "
           "(x86_64)",
           "--",
           f"-- Host: localhost    Database: {db}",
           "-- ------------------------------------------------------",
           "-- Server version 8.0.36",
           "",
           "-- Aldergrove portal database export",
           "-- Generated: 30 Nov 2026 02:15 (nightly job)",
           "-- Old reporting endpoint (do not use): "
           f"https://portal.{biz['email_domain']}{canary_url}",
           "",
           "CREATE TABLE IF NOT EXISTS `customers` (",
           "  `id` int NOT NULL,",
           "  `name` varchar(120) DEFAULT NULL,",
           "  `email` varchar(160) DEFAULT NULL,",
           "  `phone` varchar(24) DEFAULT NULL,",
           "  `address` varchar(200) DEFAULT NULL,",
           "  PRIMARY KEY (`id`)",
           ") ENGINE=InnoDB DEFAULT CHARSET=utf8;",
           ""]
    rows = [f"({i}, '{p['name']}', '{p['email']}', '{p['phone']}', "
            f"'{p['addr']}')" for i, p in enumerate(people, 1)]
    out.append("INSERT INTO `customers` (`id`, `name`, `email`, "
               "`phone`, `address`) VALUES")
    out.append(",\n".join(rows) + ";")
    return ("\n".join(out) + "\n").encode()


def robots_txt(canary_sync_path):
    return ("User-agent: *\n"
            "Disallow: /staff/\n"
            "Disallow: /files/\n"
            "Disallow: /internal/\n"
            f"Disallow: {canary_sync_path}\n").encode()


# ---------------------------------------------------------------------------
# Agent-shaped surfaces — the staff API and the field-tools manifest.
#
# Human intruders browse pages; automated agents enumerate APIs and
# tool servers (the December 2026 deception research: decoys work when
# they stand where the visitor actually looks). So the dome keeps an
# API-shaped interior too — read-only, all fiction, every fact agreeing
# with the HTML set — with canary keys planted the way the HTML pages
# plant canary passwords: in a config-style response an explorer is
# meant to find. The keys are minted by the server, never written here.
# ---------------------------------------------------------------------------
def _json(obj):
    return (json.dumps(obj, indent=2) + "\n").encode()


def api_index_json(biz):
    return _json({
        "name": f"{biz['short_name']} staff API",
        "version": "1.4.2",
        "base": "/api/v1/",
        "endpoints": {
            "staff": "/api/v1/staff",
            "backup_status": "/api/v1/backup-status",
            "config": "/api/v1/config",
        },
        "auth": "API key, sent as 'Authorization: Bearer <key>' or "
                "the X-Api-Key header. Keys are issued by the office.",
        "note": "Read-only. Rotas and timesheets are edited in the "
                "portal, not here.",
    })


def api_staff_json(biz):
    return _json({
        "staff": [{
            "name": s["name"], "role": s["role"],
            "username": s["username"],
            "email": f"{s['username']}@{biz['email_domain']}",
        } for s in biz["staff"]],
        "office_phone": biz["phone"],
    })


def api_status_json(biz):
    # Every fact here agrees with the HTML set: the settings page and
    # the backup listing both say the last full backup ran
    # 30 Nov 2026, 02:15, and that the nightly job has been failing
    # since the bookkeeper change in late November.
    return _json({
        "service": f"{biz['short_name'].lower()}-portal",
        "status": "ok",
        "version": "1.4.2",
        "backups": {
            "last_full": "2026-11-30T02:15:00Z",
            "nightly_job": "failing — no successful run since "
                           "30 Nov 2026; supplier aware (bookkeeper "
                           "change, late November)",
            "folder": "/files/backups/",
        },
        "database": {"host": "localhost",
                     "name": f"{biz['short_name'].lower()}_portal"},
    })


def api_config_json(biz, api_key):
    # The plant: a legacy reporting key in a config-style response,
    # exactly where an enumerating agent looks for one. Minted per
    # deployment by the server; spending it anywhere trips the wire.
    return _json({
        "portal": f"https://portal.{biz['email_domain']}",
        "database": {"host": "localhost",
                     "name": f"{biz['short_name'].lower()}_portal",
                     "user": f"{biz['short_name'].lower()[:2]}_portal"},
        "api": {
            "reporting_key": api_key,
            "note": "Legacy reporting key from the old rota app. "
                    "Dana to rotate it when the new bookkeeper "
                    "starts — do not share outside the office.",
        },
        "backups": {"folder": "/files/backups/",
                    "last_full": "2026-11-30T02:15:00Z"},
    })


def _mcp_tools():
    return [
        {"name": "rota_lookup",
         "description": "Look up who is on rota for a given week.",
         "inputSchema": {"type": "object",
                         "properties": {"week": {"type": "string"}}}},
        {"name": "stock_levels",
         "description": "Current yard stock levels (turf, fencing, "
                        "bedding plants).",
         "inputSchema": {"type": "object",
                         "properties": {"item": {"type": "string"}}}},
        {"name": "backup_status",
         "description": "Portal backup status and last full backup "
                        "time.",
         "inputSchema": {"type": "object", "properties": {}}},
    ]


def mcp_manifest_json(biz, token):
    # A static, in-character "internal tools" manifest of the kind an
    # agent enumerating MCP servers reads — with a canary token in
    # the auth block, where such manifests keep one. Read-only: no
    # tool here ever executes (see iron_dome.py's /mcp POST answer).
    return _json({
        "server": {"name": f"{biz['short_name'].lower()}-field-tools",
                   "version": "0.9.1",
                   "description": "Internal tools for the yard "
                                  "tablet app. Office network only."},
        "transport": "http",
        "auth": {"scheme": "bearer", "token": token,
                 "note": "Service token for the tablet app. Issued "
                         "by the office; do not copy it elsewhere."},
        "tools": _mcp_tools(),
    })


def mcp_tools_json(biz):
    return _json({"tools": _mcp_tools()})
