// Test cases of the bundled OpenGrep rules: "ruleid" lines must match, "ok" lines must not.
// Exceptional conditions: checks that fail open, ignored errors, details sent to the client.
async function hasPermission(user: User, action: string): Promise<boolean> {
  try {
    // ok: secreview.js.fail-open-on-error
    return await policy.allows(user, action);
  } catch (error) {
    logger.warn(error);
    // ruleid: secreview.js.fail-open-on-error
    return true;
  }
}

const verifyToken = async (req, res, next) => {
  try {
    req.user = jwt.verify(req.token, key);
    // ok: secreview.js.fail-open-on-error
    next();
  } catch {
    // ruleid: secreview.js.fail-open-on-error
    next();
  }
};

const authenticate = async (req, res, next) => {
  try {
    req.user = jwt.verify(req.token, key);
    next();
  } catch (error) {
    // ok: secreview.js.fail-open-on-error
    next(error);
  }
};

class Guard {
  canAccess(user: User) {
    // ruleid: secreview.js.fail-open-on-error
    return this.policy.check(user).catch(() => true);
  }

  isTokenExpired(token: string) {
    try {
      return decode(token).exp < Date.now();
    } catch (error) {
      // ok: secreview.js.fail-open-on-error
      return true;
    }
  }
}

async function onWebhook(event) {
  try {
    // ruleid: secreview.js.verification-error-ignored
    await verifySignature(event);
  } catch (error) {}
  try {
    // ruleid: secreview.js.verification-error-ignored
    jwt.verify(event.token, key);
  } catch (error) {
    console.error(error);
  }
  try {
    // ok: secreview.js.verification-error-ignored
    jwt.verify(event.token, key);
  } catch (error) {
    return reject(event);
  }
  try {
    // ok: secreview.js.verification-error-ignored
    jwt.verify(event.token, key);
    accept(event);
  } catch (error) {}
  try {
    // ok: secreview.js.verification-error-ignored
    jwt.verify(event.token, key);
  } catch (error) {
    console.error(error);
    return reject(event);
  }
}

app.get("/report", async (req, res) => {
  try {
    res.json(await build());
  } catch (error) {
    // ruleid: secreview.js.error-details-in-response
    res.status(500).json({ error: error.message });
    // ruleid: secreview.js.error-details-in-response
    res.status(400).send(error.stack);
    // ok: secreview.js.error-details-in-response
    res.status(400).json({ error: error.message });
    // ok: secreview.js.error-details-in-response
    res.status(500).json({ error: "internal error" });
  }
});

app.use((err, req, res, next) => {
  // ruleid: secreview.js.error-details-in-response
  res.status(500).send(err);
});
