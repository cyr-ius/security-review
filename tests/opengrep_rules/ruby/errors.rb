# Test cases of the bundled OpenGrep rules: "ruleid" lines must match, "ok" lines must not.
# Exceptional conditions: checks that fail open, ignored errors, details sent to the client.
class Guard
  def allowed?(user)
    policy.allows?(user)
  rescue StandardError => e
    logger.warn(e.class)
    # ruleid: secreview.ruby.fail-open-on-error
    true
  end

  def valid_token?(token)
    begin
      JWT.decode(token, KEY)
      # ok: secreview.ruby.fail-open-on-error
      true
    rescue JWT::DecodeError
      # ok: secreview.ruby.fail-open-on-error
      false
    end
  end

  def can_access?(user)
    # ruleid: secreview.ruby.fail-open-on-error
    policy.check(user) rescue true
  end

  def receive(event)
    begin
      # ruleid: secreview.ruby.verification-error-ignored
      verify_signature(event)
    rescue StandardError => e
      logger.error(e.class)
    end
    # ruleid: secreview.ruby.verification-error-ignored
    verifier.verify(event) rescue nil
    begin
      # ok: secreview.ruby.verification-error-ignored
      verify_signature(event)
    rescue SignatureError
      raise
    end
    begin
      # ok: secreview.ruby.verification-error-ignored
      verify_signature(event)
    rescue SignatureError => e
      logger.error(e.class)
      return
    end
    process(event)
  end

  def report
    render json: build
  rescue ActiveRecord::RecordInvalid => e
    # ok: secreview.ruby.error-details-in-response
    render json: { error: e.message }, status: 422
  rescue StandardError => e
    # ruleid: secreview.ruby.error-details-in-response
    render json: { error: e.message }, status: 500
  end

  def export
    render json: build
  rescue => e
    logger.error(e.message)
    # ok: secreview.ruby.error-details-in-response
    render json: { error: "internal error" }, status: 500
    # ruleid: secreview.ruby.error-details-in-response
    render plain: e.backtrace.join("\n"), status: 500
  end
end
