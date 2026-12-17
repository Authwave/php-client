<?php
namespace Authwave;

readonly class ClientKey {
	public string $deploymentId;
	public string $secret;

	public function __construct(string $clientKey) {
		$pattern = "/\\A(\\S+)_(.{" . SODIUM_CRYPTO_SECRETBOX_KEYBYTES . "})\\z/";
		if(preg_match($pattern, $clientKey, $parts) !== 1) {
			throw new InvalidClientKeyException(
				"Authwave client key is missing or invalid. Configure the complete client key supplied for your deployment.",
			);
		}

		$this->deploymentId = $parts[1];
		$this->secret = $parts[2];
	}
}
