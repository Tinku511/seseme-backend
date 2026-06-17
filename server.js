// Load environment variables from .env into process.env
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const Stripe = require("stripe");

const app = express();
const PORT = process.env.PORT || 4000;

// Initialise Stripe with the secret key from environment variables
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

// ─── Security Middleware ───────────────────────────────────────────────────────

// helmet sets a suite of HTTP response headers that guard against common web
// vulnerabilities (XSS, clickjacking, MIME-sniffing, etc.)
app.use(helmet());

// cors restricts which origins the browser will allow to call this API.
// Requests from any origin other than http://localhost:3000 will be rejected.
app.use(
  cors({
    origin: "http://localhost:3000",
    methods: ["GET", "POST"],
    allowedHeaders: ["Content-Type", "Authorization"],
  })
);

// express-rate-limit caps the number of requests a single IP can make.
// Here we allow at most 100 requests per 15-minute window to prevent abuse
// and brute-force attacks.
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes in milliseconds
  max: 100,                  // maximum requests per window per IP
  standardHeaders: true,     // return rate-limit info in RateLimit-* headers
  legacyHeaders: false,      // disable X-RateLimit-* headers
  message: {
    error: "Too many requests, please try again later.",
  },
});
app.use(limiter);

// Parse incoming JSON request bodies
app.use(express.json());

// ─── Routes ───────────────────────────────────────────────────────────────────

// Health check – used by load balancers / uptime monitors to verify the server
// is running and accepting connections
app.get("/health", (req, res) => {
  res.status(200).json({ status: "ok" });
});

// POST /create-payment-intent
// Validates the requested amount, creates a Stripe PaymentIntent, and returns
// the clientSecret that the frontend uses to confirm the payment.
app.post("/create-payment-intent", async (req, res) => {
  try {
    const { amount } = req.body;

    // Validate that amount is present and is a positive number
    if (amount === undefined || amount === null) {
      return res.status(400).json({ error: "amount is required." });
    }

    const parsedAmount = Number(amount);

    if (!Number.isFinite(parsedAmount) || parsedAmount <= 0) {
      return res
        .status(400)
        .json({ error: "amount must be a positive number." });
    }

    // Stripe amounts are expressed in the smallest currency unit (e.g. cents).
    // If the frontend sends a value already in cents, remove the * 100 below.
    const paymentIntent = await stripe.paymentIntents.create({
      amount: Math.round(parsedAmount), // amount in cents
      currency: "usd",
      automatic_payment_methods: { enabled: true },
    });

    return res.status(200).json({ clientSecret: paymentIntent.client_secret });
  } catch (err) {
    // Distinguish Stripe errors from unexpected server errors
    if (err.type && err.type.startsWith("Stripe")) {
      console.error("Stripe error:", err.message);
      return res.status(402).json({ error: err.message });
    }

    console.error("Unexpected error:", err);
    return res.status(500).json({ error: "Internal server error." });
  }
});

// ─── 404 Fallback ─────────────────────────────────────────────────────────────

app.use((req, res) => {
  res.status(404).json({ error: "Route not found." });
});

// ─── Start Server ─────────────────────────────────────────────────────────────

app.listen(PORT, () => {
  console.log(`✅  seseme-backend running on http://localhost:${PORT}`);
});
