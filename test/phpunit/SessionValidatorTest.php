<?php
namespace Authwave\Test;

use Authwave\ClientKey;
use Authwave\SessionValidator;
use Authwave\SessionValidationResponse;
use RuntimeException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class SessionValidatorTest extends TestCase {
	#[DataProvider("validationResults")]
	public function testValidate_authenticatesRequestsAndRequiresAnAuthenticResponse(bool $valid, bool $tampered):void {
		$secret = str_repeat("s", 32);
		$transport = function(string $uri, string $body, string $signature)use($secret, $valid, $tampered):SessionValidationResponse {
			self::assertSame("https://login.example.test/session/deployment/", $uri);
			self::assertSame(hash_hmac("sha256", $body, $secret), $signature);
			$data = json_decode($body);
			self::assertSame("session", $data->sessionId);
			self::assertFalse($data->active);

			return new SessionValidationResponse(json_encode(["valid" => $valid]), $tampered ? "forged"
				: hash_hmac("sha256", $data->nonce . "\n" . ($valid ? "1" : "0"), $secret));
		};
		$sut = new SessionValidator(new ClientKey("deployment_" . $secret), "login.example.test", $transport);

		if($tampered) {
			$this->expectException(RuntimeException::class);
		}

		self::assertSame($valid, $sut->validate("session", false));
	}

	#[DataProvider("responseExpiries")]
	public function testValidateResponseUsesTheCurrentProviderPolicy(int $expiry, bool $valid):void {
		$secret = str_repeat("s", 32);
		$calls = 0;
		$transport = function(string $uri, string $body, string $signature)use($secret, $valid, &$calls):SessionValidationResponse {
			$calls++;
			$data = json_decode($body);
			return new SessionValidationResponse(json_encode(["valid" => $valid]),
				hash_hmac("sha256", $data->nonce . "\n" . ($valid ? "1" : "0"), $secret));
		};
		$sut = new SessionValidator(new ClientKey("deployment_" . $secret), "login.example.test", $transport);
		$data = new \Authwave\ResponseData\UserResponseData("user", "user@example.test",
			sessionId: "session", expiresAt: $expiry);
		self::assertSame($valid, $sut->validateResponse($data, true));
		self::assertSame(1, $calls);
	}

	public static function responseExpiries():iterable {
		yield "unlimited" => [0, true];
		yield "unlimited but revoked" => [0, false];
		yield "old expiry with disabled provider limit" => [1, true];
		yield "expired provider session" => [1, false];
	}

	public static function validationResults():iterable {
		yield [true, false];
		yield [false, false];
		yield [true, true];
	}
}
