// Test cases of the bundled OpenGrep rules: "ruleid" lines must match, "ok" lines must not.
// Exceptional conditions: checks that fail open, ignored errors, details sent to the client.
package main

import (
	"fmt"
	"log"
	"net/http"
	"runtime/debug"

	"golang.org/x/crypto/bcrypt"
)

func hasPermission(user string) bool {
	allowed, err := policy.Allows(user)
	if err != nil {
		log.Println("policy unavailable")
		// ruleid: secreview.go.fail-open-on-error
		return true
	}
	return allowed
}

func (g *Guard) IsAllowed(user string) (bool, error) {
	if err := g.load(user); err != nil {
		// ruleid: secreview.go.fail-open-on-error
		return true, nil
	}
	// ok: secreview.go.fail-open-on-error
	return true, nil
}

func verifySignature(body []byte) error {
	key, err := loadKey()
	if err != nil {
		// ruleid: secreview.go.fail-open-on-error
		return nil
	}
	if err := key.Check(body); err != nil {
		// ok: secreview.go.fail-open-on-error
		return err
	}
	return nil
}

func isTokenExpired(token string) bool {
	claims, err := parse(token)
	if err != nil {
		// ok: secreview.go.fail-open-on-error
		return true
	}
	return claims.Expired()
}

func login(hash, password []byte, token string) error {
	// ruleid: secreview.go.verification-error-ignored
	_ = bcrypt.CompareHashAndPassword(hash, password)
	// ruleid: secreview.go.verification-error-ignored
	claims, _ := verifyToken(token)
	use(claims)
	// ok: secreview.go.verification-error-ignored
	valid, _ := verifyToken(token)
	use(valid)
	// ok: secreview.go.verification-error-ignored
	return bcrypt.CompareHashAndPassword(hash, password)
}

func session(token string) bool {
	// ok: secreview.go.verification-error-ignored
	claims, _ := verifyToken(token)
	if claims == nil {
		return false
	}
	return true
}

func report(w http.ResponseWriter, r *http.Request) {
	if err := build(w); err != nil {
		// ruleid: secreview.go.error-details-in-response
		http.Error(w, err.Error(), http.StatusInternalServerError)
		// ruleid: secreview.go.error-details-in-response
		http.Error(w, string(debug.Stack()), 500)
		// ruleid: secreview.go.error-details-in-response
		fmt.Fprintf(w, "failed: %v", err)
		// ok: secreview.go.error-details-in-response
		http.Error(w, err.Error(), http.StatusBadRequest)
		// ok: secreview.go.error-details-in-response
		http.Error(w, http.StatusText(500), http.StatusInternalServerError)
	}
}

func ginReport(c *gin.Context) {
	if err := run(); err != nil {
		// ruleid: secreview.go.error-details-in-response
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
	}
}
