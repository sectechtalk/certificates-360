// NEW HIRE > Start here and Project setup (owner, 2026-12-05: every 360 app gets the same New hire section as Entity 360:
// Start here, Project setup, Feature requests). Static pages, built with app.js's el() at render time (text only, never
// HTML). The older New hire guide (#newhire, newhire.js) stays under Orientation and folds in here later.
// Write it generically: this file ships in the public repo, so no host names, people, paths, domains or addresses.

// [step, what to do, page]
const START_STEPS = [
  ['Open the New hire guide', 'What needs you today, with live counts from the inventory, and a first-week plan you tick off as you go.', 'newhire'],
  ['See what expires soon', 'Expiry lists every certificate by days left. The tiles at the top pick a band.', 'expiry'],
  ['Check the collectors', 'c360 only knows what its collectors read. A failed collector silently drops its source from every other page.', 'collectors'],
  ['Find a certificate', 'Issued is every certificate c360 has seen, one row each, linked to its key and every place it is installed.', 'issued'],
  ['Set up your copy', 'Project setup says how c360 runs, the update command, and what sign-in and the collectors need.', 'setup'],
  ['Ask for something', 'Feature requests files a ticket in r360 with Certificates 360 already chosen.', 'feedback'],
];

// [section, what it is for]
const START_MENU = [
  ['New hire', 'Start here (this page), Project setup, and Feature requests.'],
  ['Orientation', 'The New hire guide: what needs you today, what you own, a first-week plan and the words you will hear.'],
  ['Inventory', 'Every certificate, key, store and secret c360 reads: Expiry, Posture, Discovery, Secrets, Issued, HSM, Allocations and Collectors.'],
  ['Hardening', 'AD CS hardening, the issued certificates review, CA hierarchy and health, findings, AD CS targets, the risk trend, PQC readiness, and why a CA cannot simply be converted to post-quantum.'],
  ['Detect and respond', 'Detections: certificate and key events worth a look.'],
  ['Changes', 'Renewals, revocations and change requests.'],
  ['Tests', 'Certificate test, issuer tests and troubleshooting.'],
];

// [to do this, PowerShell 7 on the Docker host, in the c360 folder]
const SETUP_LOCAL = [
  ['Open it', 'http://localhost:3360 (asks you to sign in with Entra ID and MFA, unless it runs the demo)'],
  ['After a merge: pull and rebuild', 'git pull; docker compose up -d --build'],
  ['Is it healthy?', 'docker ps --filter name=c360   (shows healthy)'],
  ['Try it with fictional data, no secrets and no HSM', 'docker compose -f compose.demo.yaml up -d --build'],
  ['Stop the demo', 'docker compose -f compose.demo.yaml down'],
  ['Manual API calls that change something', 'Send the header X-C360-Request: 1 with every POST.'],
];

// [part, needs]
const SETUP_NEEDS = [
  ['The dashboard', 'Docker Desktop (or Node 22 for the demo). It binds to 127.0.0.1; LAN access is an explicit .env setting with a firewall rule.'],
  ['Sign-in', 'A Microsoft Entra ID sign-in with MFA, by a member of the c360 group. tools/Register-C360SignIn.ps1 sets up the app, group and Conditional Access policy (Global Administrator, or Application Administrator plus Conditional Access Administrator).'],
  ['Sign-in from other computers', 'https: a certificate in local/tls (tools/Invoke-C360LanTls.ps1 gets one from Let\'s Encrypt). Plain http works on the Docker host only.'],
  ['The full setup', 'A Thales Luna partition and its Crypto Officer PIN in the SecretManagement vault (scripts/Initialize-C360Host.ps1 checks it). Never guess the PIN: 10 wrong tries lock it.'],
  ['Collectors', 'Each computer runs its own read-only collectors, hourly. No remoting, WinRM or SSH between computers.'],
  ['Tests before a pull request', 'npm test and npm run check.'],
];

function startTable(head, rows) {
  return el('table', { class: 'nh-table' },
    el('thead', {}, el('tr', {}, head.map(c => el('th', { scope: 'col' }, c)))),
    el('tbody', {}, rows.map(([k, ...rest]) => el('tr', {}, el('th', { scope: 'row' }, k), rest.map(c => el('td', {}, c))))));
}

function renderStart() {
  return el('div', { class: 'pad trouble-doc' },
    el('h2', {}, 'Welcome to Certificates 360'),
    el('p', {}, 'Certificates 360 (c360) is the one place that lists every certificate, private key and secret this company has: where each one is installed, when it expires, how its key is protected, and its renewal and revocation history. Small read-only collectors read each source; looking never changes anything.'),
    el('h2', {}, 'Your first hour'),
    el('ol', {}, START_STEPS.map(([title, text, tab]) => el('li', {}, el('a', { href: `#${tab}` }, el('strong', {}, title)), ` ${text}`))),
    el('h2', {}, 'What each menu section is for'),
    startTable(['Section', 'What it is for'], START_MENU));
}

function renderSetup() {
  return el('div', { class: 'pad trouble-doc' },
    el('h2', {}, 'Run it on the Docker host'),
    el('p', {}, 'c360 runs in the Docker container c360 on one Windows host with Docker Desktop, port 3360, and restarts itself whenever Docker starts. Run these in PowerShell 7 in the c360 folder.'),
    startTable(['To do this', 'Run this'], SETUP_LOCAL),
    el('h2', {}, 'What each part needs'),
    startTable(['Part', 'Needs'], SETUP_NEEDS),
    el('p', { class: 'small' }, 'README.md has every step in full: Getting started, Sign-in, Run with Docker and the collectors.'));
}

if (typeof module !== 'undefined') module.exports = { START_STEPS, START_MENU, SETUP_LOCAL, SETUP_NEEDS };
