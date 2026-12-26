<?php
// Test cases of the bundled OpenGrep rules: "ruleid" lines must match, "ok" lines must not.
// Exceptional conditions: checks that fail open, ignored errors, details sent to the client.
class Guard
{
    public function hasPermission($user): bool
    {
        try {
            return $this->policy->allows($user);
        } catch (\Exception $e) {
            Log::warning('policy unavailable');
            // ruleid: secreview.php.fail-open-on-error
            return true;
        }
    }

    public function verifyToken($token): bool
    {
        try {
            JWT::decode($token, $this->key);
            // ok: secreview.php.fail-open-on-error
            return true;
        } catch (\Exception $e) {
            // ok: secreview.php.fail-open-on-error
            return false;
        }
    }

    public function receive($event)
    {
        try {
            // ruleid: secreview.php.verification-error-ignored
            $this->verifySignature($event);
        } catch (\Exception $e) {
        }
        try {
            // ruleid: secreview.php.verification-error-ignored
            Webhook::verifyHeader($event);
        } catch (\Exception $e) {
            $this->logger->error('bad signature');
        }
        try {
            // ok: secreview.php.verification-error-ignored
            $this->verifySignature($event);
        } catch (\Exception $e) {
            throw $e;
        }
        try {
            // ok: secreview.php.verification-error-ignored
            $this->verifySignature($event);
        } catch (\Exception $e) {
            $this->logger->error('bad signature');
            return;
        }
        $this->process($event);
    }

    public function report()
    {
        try {
            return $this->build();
        } catch (ValidationException $e) {
            // ok: secreview.php.error-details-in-response
            return response()->json(['error' => $e->getMessage()], 422);
        } catch (\Exception $e) {
            // ruleid: secreview.php.error-details-in-response
            return response()->json(['error' => $e->getMessage()], 500);
        }
    }
}

try {
    $pdo = new PDO($dsn);
} catch (PDOException $e) {
    // ruleid: secreview.php.error-details-in-response
    echo 'Error: ' . $e->getMessage();
    // ruleid: secreview.php.error-details-in-response
    die($e->getMessage());
    // ok: secreview.php.error-details-in-response
    error_log($e->getMessage());
}
