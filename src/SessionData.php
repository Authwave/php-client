<?php
namespace Authwave;

use Authwave\ResponseData\BaseResponseData;
use Authwave\ResponseData\UserResponseData;

class SessionData {
	private bool $callbackInvoked = false;
	private ?int $authenticatedAt = null;
	private ?int $lastActivityAt = null;

	public function __construct(
		private readonly ?Token $token = null,
		private readonly ?BaseResponseData $data = null,
		private readonly ?string $returnQuery = null,
	) {
	}

	/** Enforce the encrypted login policy locally; background requests never extend idle time. */
	public function validateActivity(bool $active, ?int $now = null):bool {
		$data = $this->getData();
		if(!$data instanceof UserResponseData) {
			return false;
		}
		$now ??= time();

		if(!$this->initialiseActivity($data, $now) || $this->hasExpired($data, $now)) {
			return false;
		}
		if($active) {
			$this->lastActivityAt = $now;
		}
		return true;
	}

	private function initialiseActivity(UserResponseData $data, int $now):bool {
		// Older serialised responses may not have the newly added policy fields.
		$policy = get_object_vars($data);
		if(($data->sessionId ?? null) !== null && ($policy["authenticatedAt"] ?? 0) <= 0) {
			return false;
		}
		$this->authenticatedAt ??= ($policy["authenticatedAt"] ?? 0) > 0 ? $policy["authenticatedAt"] : $now;
		$this->lastActivityAt ??= $this->authenticatedAt;
		return true;
	}

	private function hasExpired(UserResponseData $data, int $now):bool {
		$policy = get_object_vars($data);
		$maximum = $policy["maximumLifetimeMinutes"] ?? 0;
		$idle = $policy["idleTimeoutMinutes"] ?? 0;
		return (($data->expiresAt ?? 0) > 0 && $now >= $data->expiresAt)
			|| ($maximum > 0 && $now >= $this->authenticatedAt + $maximum * 60)
			|| ($idle > 0 && $now >= $this->lastActivityAt + $idle * 60);
	}

	public function hasAuthenticatedData():bool {
		return $this->data instanceof UserResponseData;
	}

	public function getToken():Token {
		if(!isset($this->token)) {
			throw new NotLoggedInException();
		}

		return $this->token;
	}

	public function getData():BaseResponseData {
		if(!isset($this->data)) {
			throw new NotLoggedInException();
		}

		return $this->data;
	}

	public function hasInvokedAuthenticationCallback():bool {
		return $this->callbackInvoked;
	}

	public function markAuthenticationCallbackInvoked():void {
		$this->callbackInvoked = true;
	}

	public function getReturnQuery():?string {
		return $this->returnQuery;
	}
}
