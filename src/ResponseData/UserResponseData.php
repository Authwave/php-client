<?php
namespace Authwave\ResponseData;

use Authwave\InvalidUserDataSerializationException;

class UserResponseData extends BaseResponseData {
	/** Property names match the encrypted provider response.
	 * @SuppressWarnings("PHPMD.LongVariable")
	 */
	public function __construct(
		private readonly string $uuid,
		private readonly string $email,
		?string $message = null,
		public readonly ?string $sessionId = null,
		public readonly ?int $expiresAt = null,
		public readonly int $maximumLifetimeMinutes = 0,
		public readonly int $idleTimeoutMinutes = 0,
		public readonly int $authenticatedAt = 0,
	) {
		if(($sessionId === null) !== ($expiresAt === null) || $sessionId === "") {
			throw new InvalidUserDataSerializationException("Invalid managed session data.");
		}

		if($maximumLifetimeMinutes < 0 || $maximumLifetimeMinutes > 65535
		|| $idleTimeoutMinutes < 0 || $idleTimeoutMinutes > 65535 || $authenticatedAt < 0) {
			throw new InvalidUserDataSerializationException("Invalid session timeout settings.");
		}

		parent::__construct($message);
	}

	public static function fromJson(string $json):self {
		$data = json_decode($json);
		if(!is_object($data) || !isset($data->email) || !is_string($data->email)) {
			throw new InvalidUserDataSerializationException();
		}
		$id = $data->uuid ?? $data->id ?? null;
		if(!is_string($id)) {
			throw new InvalidUserDataSerializationException();
		}
		return new self(
			$id,
			$data->email,
			sessionId: $data->sessionId ?? null,
			expiresAt: $data->expiresAt ?? null,
			maximumLifetimeMinutes: $data->maximumLifetimeMinutes ?? 0,
			idleTimeoutMinutes: $data->idleTimeoutMinutes ?? 0,
			authenticatedAt: $data->authenticatedAt ?? 0,
		);
	}

	public function getId():string {
		return $this->uuid;
	}

	public function getEmail():string {
		return $this->email;
	}

}
