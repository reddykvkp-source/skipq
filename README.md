# Tray — campus food, without the wait

Tray is a campus food ordering app and installable PWA. Students order ahead from campus canteens, track their order live, pick it up with a QR pass and earn Tray Points. Canteens get a shared kitchen board on the partner dashboard.

## Features

- **Student app** (`/app`): browse canteens and menus, search, cart and checkout, live order tracking, pickup QR pass, Tray Points, veg-only filter, profile and saved addresses.
- **Accounts**: customer sign up and sign in, password change, and account deletion. Each customer has their own profile, tray, orders and points, saved on the device and synced with the server.
- **Partner dashboard** (`/partner`): canteen sign in, live kitchen board, menu and stock management, offers and analytics.
- **Website**: marketing home page, privacy policy (`/privacy`) and terms (`/terms`).
- **PWA**: web manifest, service worker, offline app shell and install prompt.
- **Payments**: optional Razorpay checkout when server keys are set.

## Tech stack

- Vite 8, React 19, lucide-react, qrcode.react
- Vitest for unit tests
- A small Node server written as a Vite plugin (`server/trayServer.js`). It serves the API routes (`/api/...`) and keeps shared state in JSON files under `.data/`.

## Requirements

- Node.js 20.19+ or 22.12+ (tested on Node 24)
- npm

## Getting started

```bash
npm install
npm run dev
```

Open http://localhost:3000.

### Scripts

| Command | What it does |
| --- | --- |
| `npm run dev` | Start the app and the Tray server on port 3000 |
| `npm run build` | Build the production files into `dist/` |
| `npm run preview` | Serve the built app (and the Tray server plugin) on port 3000 |
| `npm test` | Run the unit tests |

## Demo logins

Customer sign-in on `/app`:

| Name | Email | Password |
| --- | --- | --- |
| Aarav Sharma | `aarav.sharma@campus.edu` | `tray1234` |
| Priya Nair | `priya.nair@campus.edu` | `tray1234` |

Canteen sign-in on `/partner`: pick a canteen and use the password `tray1234` (for example, `dosa-junction` or `mocha-lab`).

The demo accounts are created on first start. They are for demos and local use only. Change the demo passwords and the seeded accounts before any real use.

You can also sign up with your own email. Passwords need at least 8 characters.

## Data and privacy

- The server writes runtime data to `.data/` (`tray-state.json`, `vendor-auth.json`, `customer-auth.json`). This folder is ignored by Git and is not part of this repository.
- Passwords are stored as salted scrypt hashes, never as plain text.
- Customer sessions use bearer tokens held in `localStorage`. A customer can delete their own account from Profile. Deletion removes the server account, saved data, all active sessions and their orders on the canteen board.
- Without the Tray server, the demo customer accounts still work as a local demo login. Data then stays in the browser only.

## Environment variables

Both are optional:

| Variable | Use |
| --- | --- |
| `RAZORPAY_KEY_ID`, `RAZORPAY_KEY_SECRET` | Enable Razorpay payments on the server. Payments are off when these are missing. |

## Project structure

```
├── index.html
├── vite.config.js
├── public/            # manifest, service worker, icons and images
├── server/
│   ├── trayServer.js  # Vite plugin: API routes, sessions, state and payments
│   └── trayServer.test.js
└── src/
    ├── App.jsx        # routes: /, /app, /partner, /privacy, /terms
    ├── data.js        # canteens, menus, seed orders and campus spots
    ├── app/           # student app views (home, cart, orders, profile)
    ├── components/    # shared UI parts
    ├── lib/           # auth, cart, orders, sync, stores, payments, analytics
    ├── pages/         # website, legal pages, student app, partner dashboard
    └── styles/        # CSS for the website, app and dashboard
```

## Deployment

The Tray server is a Vite plugin. It runs with `npm run dev` and `npm run preview`. A static host such as GitHub Pages serves only the files in `dist/` and has no `/api` routes, so customer accounts, the kitchen board, live sync and payments need a Node server. On a static host, the demo login still works as a local, on-device demo.

## Tests

```bash
npm test
```

The tests cover the server helpers (password hashing, account builders, payments, customer account helpers) and the client libraries (auth, cart, orders, customer data, search, analytics).
