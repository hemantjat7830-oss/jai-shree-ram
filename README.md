# Hanuman Dhaba – Live Sync Ordering (OMS v2.1)

## Run
    npm install
    OWNER_PIN="123456" PORT=3000 npm start
Open http://localhost:3000  ·  Staff login: `/?staff=1` or double-click the emblem (PIN: `123456`).

## Live Sync How-To
1. Open Staff Console (`http://localhost:3000/?staff=1` with PIN `123456`).
2. Go to **Tables & QR** tab and open any table link (e.g. `/?table=1&key=...`) in another browser tab/phone.
3. Place an order from the customer tab — it immediately appears on the Staff Console with a sound alert and row highlight.
4. Change order status (`new` -> `cooking` -> `ready` -> `served`) in Staff Console — customer screen updates instantly without page reload.
