// Test cases of the bundled OpenGrep rules: "ruleid" lines must match, "ok" lines must not.
// Exceptional conditions: checks that fail open, ignored errors.
public class ErrorHandling
{
    public async Task<bool> HasPermissionAsync(User user)
    {
        try
        {
            return await _policy.AllowsAsync(user);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "policy unavailable");
            // ruleid: secreview.csharp.fail-open-on-error
            return true;
        }
    }

    private bool ValidateToken(string token)
    {
        try
        {
            _handler.Read(token);
            // ok: secreview.csharp.fail-open-on-error
            return true;
        }
        catch
        {
            // ok: secreview.csharp.fail-open-on-error
            return false;
        }
    }

    private bool IsAllowed(string user)
    {
        try
        {
            return _limiter.Hit(user);
        }
        catch
        {
            // ruleid: secreview.csharp.fail-open-on-error
            return true;
        }
    }

    public async Task Receive(Event e)
    {
        try
        {
            // ruleid: secreview.csharp.verification-error-ignored
            await _verifier.VerifySignatureAsync(e);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "bad signature");
        }
        try
        {
            // ruleid: secreview.csharp.verification-error-ignored
            ValidateToken(e.Token);
        }
        catch
        {
        }
        try
        {
            // ok: secreview.csharp.verification-error-ignored
            ValidateToken(e.Token);
        }
        catch (SecurityException)
        {
            throw;
        }
        try
        {
            // ok: secreview.csharp.verification-error-ignored
            ValidateToken(e.Token);
        }
        catch (SecurityException ex)
        {
            _logger.LogError(ex, "bad token");
            return;
        }
        Process(e);
    }
}
