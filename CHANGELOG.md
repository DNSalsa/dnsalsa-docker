# Changelog

## 1.2.4

- Security: the page only answers to an IP address, `localhost` or a local name such as `truenas` or `truenas.local`. A website could point its own domain at the page (DNS rebinding), read the pairing code and pair the connector with someone else's account.
- Open the page through your own domain or a reverse proxy? Add that name to the new `DNSALSA_HOSTS`.

## 1.2.3

- cloudflared 2026.12.2.

## 1.2.2

- cloudflared 2026.12.1.

## 1.2.1

- cloudflared 2026.12.0.

## 1.2.0

- Picks up a replaced tunnel by itself. When DNSalsa gives your tunnel a new token (for example when it moves to another Cloudflare account), the connector fetches the new token and restarts cloudflared, so you don't have to pair again. It checks every few hours, and soon after cloudflared stops.
- Sends its version to DNSalsa, so support can see which connector you run.

## 1.1.7

- cloudflared 2026.11.2.

## 1.1.6

- cloudflared 2026.11.1.

## 1.1.5

- cloudflared 2026.11.0.

## 1.1.4

- While it waits for pairing, the page updates in place instead of reloading every 4 seconds: no flash, and much less data.

## 1.1.3

- A **Copy** button next to the pairing code.

## 1.1.2

- Clearer pairing steps: step 2 explains what the route is, with an example for a service on another machine and one on this machine.

## 1.1.1

- cloudflared 2026.10.7.

## 1.1.0

- Dynamic DNS without a tunnel, also on a free DNSalsa account. Pair under **Setup → Dynamic DNS → DNSalsa connector** in the dashboard, and the connector keeps your hostname on your home address: it looks up your IPv4 and IPv6 address and sends both to DNSalsa in one update.
- On the page: switches for IPv4 and IPv6, and how often to check (30 seconds to 1 hour, 5 minutes by default). Turning one off removes that record. `DNSALSA_IPV4`, `DNSALSA_IPV6` and `DNSALSA_INTERVAL` in `compose.yaml` set the starting values.
- An address the connector can't find three times in a row (you lost IPv6, say) gets its record removed, so the name doesn't point at an old address.

## 1.0.0

- First version: pair with a code, the route comes from the DNSalsa dashboard, and a check of the reverse proxy setting when Home Assistant is behind the route.
