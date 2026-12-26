// Test cases of the bundled OpenGrep rules: "ruleid" lines must match, "ok" lines must not.
// Exceptional conditions: checks that fail open, ignored errors.
class ErrorHandling {
    fun hasPermission(user: User): Boolean {
        try {
            return policy.allows(user)
        } catch (e: Exception) {
            log.warn("policy unavailable", e)
            // ruleid: secreview.kotlin.fail-open-on-error
            return true
        }
    }

    fun isAllowed(user: User): Boolean = try {
        limiter.hit(user)
    } catch (e: Exception) {
        // ruleid: secreview.kotlin.fail-open-on-error
        true
    }

    fun canAccess(user: User): Boolean {
        // ruleid: secreview.kotlin.fail-open-on-error
        return runCatching { policy.allows(user) }.getOrDefault(true)
    }

    fun verifyToken(token: String): Boolean {
        return try {
            parser.parse(token)
            // ok: secreview.kotlin.fail-open-on-error
            true
        } catch (e: JwtException) {
            // ok: secreview.kotlin.fail-open-on-error
            false
        }
    }

    fun receive(event: Event) {
        try {
            // ruleid: secreview.kotlin.verification-error-ignored
            verifySignature(event)
        } catch (e: SecurityException) {
        }
        try {
            // ruleid: secreview.kotlin.verification-error-ignored
            verifier.verify(event.token)
        } catch (e: JWTVerificationException) {
            log.error("bad token", e)
        }
        try {
            // ok: secreview.kotlin.verification-error-ignored
            verifier.verify(event.token)
        } catch (e: JWTVerificationException) {
            throw AccessDeniedException("bad token")
        }
        try {
            // ok: secreview.kotlin.verification-error-ignored
            verifier.verify(event.token)
        } catch (e: JWTVerificationException) {
            log.error("bad token", e)
            return
        }
        try {
            // ok: secreview.kotlin.verification-error-ignored
            verifier.verify(event.token)
            accept(event)
        } catch (e: JWTVerificationException) {
        }
        process(event)
    }
}
