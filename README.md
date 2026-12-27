# Shield Wall

One shield in front of all your websites. It blocks attackers, lets them "find" a customer database that is made up from start to finish, and shows you every step they took.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/owner-page-dark.png">
  <img src="docs/owner-page-light.png" width="920" alt="The owner's page. The headline says that 1 intruder fell for the trap. Below it is a row of four round shields, one for each site, and a list of what the intruder did: tried a database attack, took the fake secrets file, got into the fake admin area and downloaded 500 fake customers.">
</picture>

*The sites, addresses and intruders in this picture are made up.*

## What happens when someone…

| | |
|---|---|
| **visits your site** | They get your site, as if the shield weren't there. Nothing about them is stored. |
| **attacks it** | The attack is refused before it reaches your site. |
| **looks for your secrets**, such as `/.env` or `/admin` | They find passwords, an admin area and a list of customers. All of it is fake. |
| **falls for it** | They can't send anything to any of your sites for 1, 6 or 24 hours. You see what they did. An AI gives itself away by following a note that people never see. |

## Put it up

You need a Cloudflare account with your site's domain on it. The free plan is enough. Your site itself doesn't change.

1. **Put this repository on Cloudflare.** In the [dashboard](https://dash.cloudflare.com), open Workers & Pages and press Create application. Choose GitHub, then this repository. (Not yours? Fork it first.) Make sure the name is `shield-wall`, and press Save and Deploy.
2. **Set your key.** Open the new Worker, then Settings. Under Variables and Secrets, add a secret named `SHIELD_KEY`. Make up any password with at least 16 characters, and press Deploy.
3. **Add your site.** Still in Settings, under Domains & Routes, press Add, then Route. Pick your domain and type `example.com/*`. For the failure mode choose Fail open, then press Add route.
4. **Open your site once.** Then open the Worker's own address, which ends in `workers.dev`, and sign in with your key. Your site's shield is there.

If people also use `www`, add a second route for `www.example.com/*`. For your next site, repeat steps 3 and 4.

## See it work

1. On your phone, open your site with `/.env` after its address. You'll find passwords.
2. Go to the `ADMIN_URL` in there, and sign in with the user and password below it. You'll find customers.
3. Open your owner's page. The intruder is you. Press Unblock to let yourself back in.

On a computer with Node.js 22.18 or newer, `npm run drill -- example.com` does all of that and more by itself, and tells you what held. Only point it at a site that's yours.

## Good to know

- **It refuses something it shouldn't**, such as messages from a payment service? On your owner's page, under "More for this site", add that address to the ones to leave alone.
- **Something is wrong right now?** Lock site stops anyone from sending anything to it. Visitors can still read.
- **Alerts:** add a secret named `SHIELD_ALERT_URL` with a Discord or Slack webhook address, or your [ntfy](https://ntfy.sh) topic.
- **Checks:** every 6 hours, as long as the site has visitors, it checks that the site answers, that no private files are open, and that there are no secret keys in the site's public code.
- **Privacy:** an intruder's address is deleted 30 days after they were last seen. Passwords that people type are never stored.

## What it can't do

- **Fix the site itself.** It stops many attacks, not all of them. Keep your site and its software up to date.
- **Protect what it doesn't see.** Your domain has to be on Cloudflare, and an app that talks straight to another service, such as a hosted database, goes around the shield.
- **Look inside big uploads.** Anything over 64 KB, such as a photo, is passed on without being searched.
- **Go past Cloudflare's daily limit.** The free plan has 100,000 requests a day for all your sites together, and every file a page loads counts. After that, Fail open means your sites keep working without a shield until midnight UTC.

## Take it down

In the Worker's settings, under Domains & Routes, remove the site's route. The site is back to how it was.

## Change it

Once it's on Cloudflare, every push to `main` goes live on all your sites. Run the tests first:

```sh
npm install

# Every part by itself
npm test

# The whole shield, in Cloudflare's own runtime
npm run test:real

# Try the owner's page on this computer
npm run dev
```

For `npm run dev`, first copy `.dev.vars.example` to `.dev.vars` and fill in a key.

Start reading at `src/gate.ts`, which decides what happens to each request. `src/inspect.ts` recognises attacks, `src/decoys.ts` is the trap, `src/ledger.ts` is the memory, and `src/dashboard.ts` is the owner's page.
