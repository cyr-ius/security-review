// Test cases of the bundled OpenGrep rules: "ruleid" lines must match, "ok" lines must not.
// Exceptional conditions: checks that fail open, ignored errors.
import java.security.Signature;

class ErrorHandling {
    boolean hasPermission(User user, String action) {
        try {
            return policy.allows(user, action);
        } catch (Exception e) {
            log.warn("policy unavailable", e);
            // ruleid: secreview.java.fail-open-on-error
            return true;
        }
    }

    public boolean validateToken(String token) {
        try {
            parser.parse(token);
            // ok: secreview.java.fail-open-on-error
            return true;
        } catch (JwtException e) {
            // ok: secreview.java.fail-open-on-error
            return false;
        }
    }

    boolean isTokenExpired(String token) {
        try {
            return parser.parse(token).expired();
        } catch (JwtException e) {
            // ok: secreview.java.fail-open-on-error
            return true;
        }
    }

    void receive(Event event) {
        try {
            // ruleid: secreview.java.verification-error-ignored
            verifySignature(event);
        } catch (SecurityException e) {
        }
        try {
            // ruleid: secreview.java.verification-error-ignored
            verifier.verify(event.token());
        } catch (JWTVerificationException e) {
            log.error("bad token", e);
        }
        try {
            // ok: secreview.java.verification-error-ignored
            verifier.verify(event.token());
        } catch (JWTVerificationException e) {
            throw new AccessDeniedException("bad token");
        }
        try {
            // ok: secreview.java.verification-error-ignored
            verifier.verify(event.token());
        } catch (JWTVerificationException e) {
            log.error("bad token", e);
            return;
        }
        try {
            // ok: secreview.java.verification-error-ignored
            verifier.verify(event.token());
            accept(event);
        } catch (JWTVerificationException e) {
        }
        process(event);
    }
}
