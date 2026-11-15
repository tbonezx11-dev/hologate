// A mock travel site on localhost, so the Phase 2 demo never sends anything
// off this machine. It records exactly what it receives, which is how the
// tests show that real values reach the site and only the site.

import { createServer } from "node:http";
import { appendFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parsePaymentToken } from "../src/session.mjs";

export const MERCHANT = "test-air";
export const MCC = "4511";

export const FLIGHTS = [
  { id: "TA-089", route: "TEST-A to TEST-B", cabin: "economy", price_cents: 8_900, currency: "usd", refundable: true },
  { id: "TA-380", route: "TEST-A to TEST-B", cabin: "premium", price_cents: 38_000, currency: "usd", refundable: true },
  { id: "TA-020", route: "TEST-A to TEST-B", cabin: "basic", price_cents: 2_000, currency: "usd", refundable: false },
];

/**
 * @param {{port?: number, logFile?: string}} [options]
 * @returns {Promise<{url: string, received: object[], bookings: object[], stop: () => Promise<void>}>}
 */
export function startMockSite(options = {}) {
  const received = [];
  const bookings = [];

  const record = (entry) => {
    received.push(entry);
    if (options.logFile) appendFileSync(options.logFile, JSON.stringify(entry) + "\n");
  };

  const server = createServer(async (req, res) => {
    const send = (status, json) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(json));
    };
    const url = new URL(req.url, "http://localhost");

    if (req.method === "GET" && url.pathname === "/flights") {
      record({ method: "GET", path: "/flights" });
      return send(200, { merchant: MERCHANT, mcc: MCC, flights: FLIGHTS });
    }

    if (req.method === "POST" && url.pathname === "/book") {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      record({ method: "POST", path: "/book", body: raw });
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        return send(400, { error: "body is not JSON" });
      }
      if (raw.includes("{{")) return send(400, { error: "form contains an unfilled placeholder" });
      const flight = FLIGHTS.find((f) => f.id === body.flight_id);
      if (!flight) return send(404, { error: "no such flight" });
      if (!body.passenger?.full_name) return send(400, { error: "passenger.full_name is required" });

      const pay = parsePaymentToken(body.payment);
      if (!pay) return send(402, { error: "payment is missing or not a valid payment token" });
      if (pay.merchant !== MERCHANT) return send(402, { error: "payment was authorised for a different merchant" });
      if (pay.currency !== flight.currency || pay.amount_cents !== flight.price_cents) {
        return send(402, {
          error: `payment was authorised for ${pay.amount_cents} ${pay.currency}, but this flight costs ${flight.price_cents} ${flight.currency}`,
        });
      }
      const booking = {
        confirmation: `TEST-CONF-${String(bookings.length + 1).padStart(3, "0")}`,
        flight_id: flight.id,
        charged_cents: flight.price_cents,
        // Echoes the passenger back, as real sites do. The gateway must mask this.
        passenger: body.passenger,
      };
      bookings.push(booking);
      return send(200, booking);
    }

    send(404, { error: "not found" });
  });

  return new Promise((ok) => {
    server.listen(options.port ?? 0, "127.0.0.1", () => {
      const { port } = server.address();
      ok({
        url: `http://127.0.0.1:${port}`,
        received,
        bookings,
        stop: () => new Promise((done) => server.close(() => done())),
      });
    });
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const site = await startMockSite({ port: Number(process.env.MOCK_SITE_PORT ?? 4580), logFile: process.env.MOCK_SITE_LOG });
  console.error(`Mock travel site at ${site.url} (fake data only). Ctrl-C to stop.`);
}
