<?php
namespace Authwave;

use Authwave\ProviderUri\SessionUri;
use Closure;
use RuntimeException;
use Authwave\ResponseData\UserResponseData;

readonly class SessionValidator {
	/** @var null|Closure(string, string, string):SessionValidationResponse */
	private ?Closure $transport;

	/** @param null|Closure(string, string, string):SessionValidationResponse $transport */
	public function __construct(
		private ClientKey $clientKey,
		private string $providerHost,
		?Closure $transport = null,
	) {
		$this->transport = $transport;
	}

	public function validateResponse(UserResponseData $data, bool $active):bool {
		if(($data->sessionId ?? null) === null) {
			return true;
		}

		// The provider owns the current limits, including expiry=0 for unlimited sessions.
		// A policy may have disabled a limit since the login response was issued.
		return $this->validate($data->sessionId, $active);
	}

	public function validate(string $sessionId, bool $active):bool {
		$nonce = bin2hex(random_bytes(16));
		$body = json_encode(["sessionId" => $sessionId, "active" => $active,
			"issuedAt" => time(), "nonce" => $nonce], JSON_THROW_ON_ERROR);
		$signature = hash_hmac("sha256", $body, $this->clientKey->secret);
		$uri = (string)new SessionUri($this->clientKey->deploymentId, $this->providerHost);
		$result = $this->transport === null
			? $this->send($uri, $body, $signature)
			: ($this->transport)($uri, $body, $signature);
		$data = json_decode($result->body);

		if(!is_object($data) || !is_bool($data->valid ?? null)
		|| !hash_equals(hash_hmac("sha256", $nonce . "\n" . ($data->valid ? "1" : "0"),
			$this->clientKey->secret), $result->signature)) {
			throw new RuntimeException("The provider did not return an authenticated session response.");
		}

		return $data->valid;
	}

	private function send(string $uri, string $body, string $signature):SessionValidationResponse {
		$context = stream_context_create(["http" => [
			"method" => "POST", "content" => $body, "timeout" => 5,
			"follow_location" => 0, "max_redirects" => 0,
			"header" => "Content-Type: application/json\r\nAccept: application/json\r\n"
				. "Authwave-Session-Signature: $signature\r\n",
		]]);
		set_error_handler(function():never {
			throw new RuntimeException("Unable to validate the Authwave session.");
		});

		try {
			$result = file_get_contents($uri, false, $context);
		}
		finally {
			restore_error_handler();
		}
		$headers = http_get_last_response_headers() ?? [];
		$responseSignature = "";

		foreach($headers as $header) {
			if(str_starts_with(strtolower($header), "authwave-session-signature:")) {
				$responseSignature = trim(substr($header, strlen("Authwave-Session-Signature:")));
			}
		}

		if($result === false || !preg_match('/^HTTP\/\S+ 200\b/', $headers[0] ?? "")) {
			throw new RuntimeException("Unable to validate the Authwave session.");
		}

		return new SessionValidationResponse($result, $responseSignature);
	}
}
