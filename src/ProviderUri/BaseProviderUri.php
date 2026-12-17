<?php
namespace Authwave\ProviderUri;

use Authwave\InsecureProtocolException;
use Authwave\Token;
use GT\Http\Uri;

abstract class BaseProviderUri extends Uri {
	const DEFAULT_BASE_REMOTE_URI = "login.authwave.com";
	const QUERY_STRING_CIPHER = "c";
	const QUERY_STRING_INIT_VECTOR = "i";
	const QUERY_STRING_CURRENT_URI = "u";
	const QUERY_STRING_DEPLOYMENT_ID = "d";

	protected function normaliseBaseUri(string $baseUri):Uri {
		$scheme = parse_url($baseUri, PHP_URL_SCHEME)
			?? "https";
		$host = parse_url($baseUri, PHP_URL_HOST)
			?? parse_url($baseUri, PHP_URL_PATH);
		$port = parse_url($baseUri, PHP_URL_PORT)
			?? null;

		$uri = (new Uri())
			->withScheme($scheme)
			->withHost($host)
			->withPort($port);

		$normalisedHost = strtolower(rtrim($uri->getHost(), "."));
		$isTestHttp = $uri->getScheme() === "http"
			&& str_ends_with($normalisedHost, ".test");
		$isLocalhostHttp = $uri->getScheme() === "http"
			&& str_ends_with($normalisedHost, ".localhost");
		if($uri->getHost() !== "localhost"
		&& $uri->getHost() !== "127.0.0.127"
		&& !$isTestHttp
		&& !$isLocalhostHttp
		&& $uri->getScheme() !== "https") {
			throw new InsecureProtocolException($uri->getScheme());
		}

		return $uri;
	}

	protected function buildQuery(
		Token $token,
		string $deploymentId,
		string $currentPath,
		string $message = "",
	):string {
		return http_build_query([
			self::QUERY_STRING_CIPHER => (string)$token->generateRequestCipher($message),
			self::QUERY_STRING_DEPLOYMENT_ID => $deploymentId,
			self::QUERY_STRING_INIT_VECTOR => (string)$token->getIv(),
			self::QUERY_STRING_CURRENT_URI => bin2hex($currentPath),
		]);
	}
}
