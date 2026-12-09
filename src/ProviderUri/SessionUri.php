<?php
namespace Authwave\ProviderUri;

class SessionUri extends BaseProviderUri {
	public function __construct(string $deploymentId,
		string $providerHost = self::DEFAULT_BASE_REMOTE_URI) {
		parent::__construct($this->normaliseBaseUri($providerHost)
			->withPath("/session/" . rawurlencode($deploymentId) . "/"));
	}
}
