<?php
namespace Authwave;

/** A validated incoming user creation or deletion notification. */
readonly class UserChangeNotification {
	private function __construct(
		public AuthUser $user,
		public string $action,
		public string $queryKey,
		public string $vectorKey,
	) {}

	public static function fromQuery(string $queryString, ClientKey $clientKey):?self {
		parse_str($queryString, $query);

		$queryKey = Authenticator::NEW_USER_QUERY_PARAMETER;
		$vectorKey = Authenticator::NEW_USER_IV_QUERY_PARAMETER;
		$action = "user-created";

		if(array_key_exists(Authenticator::DELETE_USER_QUERY_PARAMETER, $query)) {
			if(array_key_exists(Authenticator::NEW_USER_QUERY_PARAMETER, $query)) {
				throw new InvalidUserDataSerializationException("Ambiguous user change notification.");
			}

			$queryKey = Authenticator::DELETE_USER_QUERY_PARAMETER;
			$vectorKey = Authenticator::DELETE_USER_IV_QUERY_PARAMETER;
			$action = "user-deleted";
		}

		if(!array_key_exists($queryKey, $query)) {
			return null;
		}

		$cipher = $query[$queryKey];
		$vector = $query[$vectorKey] ?? null;

		if(!is_string($cipher) || !is_string($vector)) {
			throw new InvalidUserDataSerializationException("User change notifications require cipher and IV strings.");
		}

		$token = new Token($clientKey->secret);
		$data = $token->decodeUserChange($cipher, $vector, $clientKey->deploymentId, $action);

		return new self($data, $action, $queryKey, $vectorKey);
	}

	public function invokeDeletionCallback(?callable $onDeleted):void {
		if($onDeleted === null) {
			throw new AuthwaveException("Configure onDeleted to handle user deletion.");
		}

		$onDeleted($this->user);
	}

}
