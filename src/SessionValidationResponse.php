<?php
namespace Authwave;

readonly class SessionValidationResponse {
	public function __construct(public string $body, public string $signature) {}
}
