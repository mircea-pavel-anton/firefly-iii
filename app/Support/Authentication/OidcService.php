<?php

/**
 * OidcService.php
 * Copyright (c) 2026 james@firefly-iii.org.
 *
 * This file is part of Firefly III (https://github.com/firefly-iii).
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

declare(strict_types=1);

namespace FireflyIII\Support\Authentication;

use FireflyIII\Console\Commands\Correction\CreatesGroupMemberships;
use FireflyIII\Exceptions\FireflyException;
use FireflyIII\Models\Role;
use FireflyIII\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;

/**
 * Implements the OpenID Connect authorization code flow (with PKCE) against
 * any discovery-capable identity provider. Only interactive web logins go
 * through this service; the API guard (Passport) is not involved.
 */
class OidcService
{
    private const string SESSION_STATE    = 'oidc_state';
    private const string SESSION_NONCE    = 'oidc_nonce';
    private const string SESSION_VERIFIER = 'oidc_code_verifier';
    public const string SESSION_ID_TOKEN  = 'oidc_id_token';

    /**
     * OIDC is only considered enabled when it is switched on AND minimally configured.
     */
    public static function enabled(): bool
    {
        return true === config('oidc.enabled')
               && '' !== (string) config('oidc.issuer')
               && '' !== (string) config('oidc.client_id');
    }

    /**
     * Local (email + password) login is enabled unless the administrator disabled
     * it AND OIDC is available as an alternative. This prevents a lockout when
     * LOCAL_AUTH_ENABLED=false is set without a working OIDC configuration.
     */
    public static function localAuthEnabled(): bool
    {
        if (!self::enabled()) {
            return true;
        }

        return true === config('firefly.local_auth_enabled');
    }

    /**
     * Build the authorization URL and store state, nonce and PKCE verifier in the session.
     *
     * @throws FireflyException
     */
    public function getAuthorizationUrl(): string
    {
        $discovery = $this->getDiscoveryDocument();
        $state     = Str::random(40);
        $nonce     = Str::random(40);
        $verifier  = Str::random(128);

        session()->put(self::SESSION_STATE, $state);
        session()->put(self::SESSION_NONCE, $nonce);
        session()->put(self::SESSION_VERIFIER, $verifier);

        $params    = [
            'response_type'         => 'code',
            'client_id'             => (string) config('oidc.client_id'),
            'redirect_uri'          => route('oidc.callback'),
            'scope'                 => (string) config('oidc.scopes'),
            'state'                 => $state,
            'nonce'                 => $nonce,
            'code_challenge'        => $this->base64UrlEncode(hash('sha256', $verifier, true)),
            'code_challenge_method' => 'S256',
        ];

        return sprintf('%s?%s', $discovery['authorization_endpoint'], http_build_query($params));
    }

    /**
     * Handle the callback from the identity provider and return the matched
     * (or auto-created) Firefly III user.
     *
     * @throws FireflyException
     */
    public function handleCallback(Request $request): User
    {
        if ('' !== (string) $request->get('error')) {
            throw new FireflyException(
                sprintf('The identity provider returned an error: "%s" (%s)', $request->get('error'), $request->get('error_description'))
            );
        }

        $state       = (string) session()->pull(self::SESSION_STATE);
        $verifier    = (string) session()->pull(self::SESSION_VERIFIER);
        $nonce       = (string) session()->pull(self::SESSION_NONCE);

        if ('' === $state || !hash_equals($state, (string) $request->get('state'))) {
            throw new FireflyException('Invalid OIDC "state" value. Please try to login again.');
        }
        $code        = (string) $request->get('code');
        if ('' === $code) {
            throw new FireflyException('The identity provider did not return an authorization code.');
        }

        $tokens      = $this->exchangeCode($code, $verifier);
        $idToken     = (string) ($tokens['id_token'] ?? '');
        $accessToken = (string) ($tokens['access_token'] ?? '');
        if ('' === $idToken) {
            throw new FireflyException('The identity provider did not return an ID token.');
        }

        $claims      = $this->validateIdToken($idToken, $nonce);
        $email       = $this->findEmail($claims, $accessToken);
        $user        = $this->findOrCreateUser($email);

        // keep the ID token so logout can end the session at the provider as well.
        session()->put(self::SESSION_ID_TOKEN, $idToken);

        return $user;
    }

    /**
     * Build the RP-initiated logout URL, or return NULL when the provider has
     * no end_session_endpoint (or discovery fails during logout).
     */
    public function getEndSessionUrl(string $idToken): ?string
    {
        try {
            $discovery = $this->getDiscoveryDocument();
        } catch (FireflyException $e) {
            Log::error(sprintf('Could not build OIDC end-session URL: %s', $e->getMessage()));

            return null;
        }
        $endpoint = (string) ($discovery['end_session_endpoint'] ?? '');
        if ('' === $endpoint) {
            return null;
        }
        $params   = [
            'client_id'                => (string) config('oidc.client_id'),
            'post_logout_redirect_uri' => route('login'),
        ];
        if ('' !== $idToken) {
            $params['id_token_hint'] = $idToken;
        }

        return sprintf('%s?%s', $endpoint, http_build_query($params));
    }

    /**
     * Fetch (and cache) the provider's discovery document.
     *
     * @throws FireflyException
     */
    private function getDiscoveryDocument(): array
    {
        $issuer = rtrim((string) config('oidc.issuer'), '/');
        $key    = sprintf('oidc_discovery_%s', md5($issuer));

        return Cache::remember($key, 3600, function () use ($issuer): array {
            $url      = sprintf('%s/.well-known/openid-configuration', $issuer);
            $response = Http::timeout(10)->get($url);
            if (!$response->successful()) {
                throw new FireflyException(sprintf('Could not fetch OIDC discovery document from "%s" (HTTP %d).', $url, $response->status()));
            }
            $json     = $response->json();
            if (!is_array($json) || '' === (string) ($json['authorization_endpoint'] ?? '') || '' === (string) ($json['token_endpoint'] ?? '')) {
                throw new FireflyException(sprintf('The OIDC discovery document at "%s" is invalid or incomplete.', $url));
            }

            return $json;
        });
    }

    /**
     * Exchange the authorization code for tokens at the token endpoint.
     *
     * @throws FireflyException
     */
    private function exchangeCode(string $code, string $verifier): array
    {
        $discovery = $this->getDiscoveryDocument();
        $clientId  = (string) config('oidc.client_id');
        $secret    = (string) config('oidc.client_secret');
        $params    = [
            'grant_type'   => 'authorization_code',
            'code'         => $code,
            'redirect_uri' => route('oidc.callback'),
            'client_id'    => $clientId,
        ];
        if ('' !== $verifier) {
            $params['code_verifier'] = $verifier;
        }

        $client    = Http::timeout(10)->asForm();
        if ('' !== $secret) {
            if ('client_secret_post' === config('oidc.token_auth_method')) {
                $params['client_secret'] = $secret;
            }
            if ('client_secret_post' !== config('oidc.token_auth_method')) {
                $client = $client->withBasicAuth($clientId, $secret);
            }
        }
        $response  = $client->post((string) $discovery['token_endpoint'], $params);
        if (!$response->successful()) {
            Log::error(sprintf('OIDC token exchange failed (HTTP %d): %s', $response->status(), $response->body()));

            throw new FireflyException('Could not exchange the authorization code for tokens. Please check the logs.');
        }
        $json      = $response->json();
        if (!is_array($json)) {
            throw new FireflyException('The token endpoint returned an unexpected response.');
        }

        return $json;
    }

    /**
     * Decode the ID token and validate its claims. The token was received
     * directly from the token endpoint over TLS with client authentication,
     * so per OIDC Core 3.1.3.7 TLS server validation stands in for checking
     * the token signature.
     *
     * @throws FireflyException
     */
    private function validateIdToken(string $idToken, string $nonce): array
    {
        $parts     = explode('.', $idToken);
        if (3 !== count($parts)) {
            throw new FireflyException('The ID token is malformed.');
        }
        $claims    = json_decode($this->base64UrlDecode($parts[1]), true);
        if (!is_array($claims)) {
            throw new FireflyException('The ID token payload could not be decoded.');
        }

        $discovery = $this->getDiscoveryDocument();
        if (($claims['iss'] ?? null) !== ($discovery['issuer'] ?? null)) {
            throw new FireflyException('The ID token was issued by an unexpected issuer.');
        }
        $audience  = $claims['aud'] ?? [];
        $audience  = is_array($audience) ? $audience : [$audience];
        if (!in_array((string) config('oidc.client_id'), $audience, true)) {
            throw new FireflyException('The ID token audience does not include this client.');
        }
        if (!is_numeric($claims['exp'] ?? null) || (int) $claims['exp'] < time() - 60) {
            throw new FireflyException('The ID token has expired.');
        }
        if ('' === $nonce || !hash_equals($nonce, (string) ($claims['nonce'] ?? ''))) {
            throw new FireflyException('The ID token nonce does not match. Please try to login again.');
        }

        return $claims;
    }

    /**
     * Get the user's email address from the ID token claims, falling back to
     * the userinfo endpoint.
     *
     * @throws FireflyException
     */
    private function findEmail(array $claims, string $accessToken): string
    {
        $claim = (string) config('oidc.email_claim');
        $email = (string) ($claims[$claim] ?? '');
        if ('' !== $email) {
            return $email;
        }

        $discovery = $this->getDiscoveryDocument();
        $endpoint  = (string) ($discovery['userinfo_endpoint'] ?? '');
        if ('' !== $endpoint && '' !== $accessToken) {
            $response = Http::timeout(10)->withToken($accessToken)->get($endpoint);
            if ($response->successful()) {
                $email = (string) ($response->json($claim) ?? '');
            }
        }
        if ('' === $email) {
            throw new FireflyException(
                sprintf('The identity provider did not provide a "%s" claim. Check the requested scopes (OIDC_SCOPES) and the OIDC_EMAIL_CLAIM setting.', $claim)
            );
        }

        return $email;
    }

    /**
     * Match the email address to a user, creating one when allowed. Mirrors
     * the provisioning behavior of the remote_user_guard.
     *
     * @throws FireflyException
     */
    private function findOrCreateUser(string $email): User
    {
        /** @var null|User $user */
        $user = User::query()->where('email', $email)->first();
        if (null === $user && true !== config('oidc.auto_create_users')) {
            Log::channel('audit')->warning(sprintf('OIDC login denied for unknown user "%s" (auto-creation is disabled).', $email));

            throw new FireflyException('You are not allowed to access this Firefly III installation. Please contact the administrator.');
        }
        if (null === $user) {
            Log::channel('audit')->info(sprintf('OIDC login: user "%s" does not exist yet and will be created.', $email));
            $user       = User::create(['blocked' => false, 'blocked_code' => null, 'email' => $email, 'password' => bcrypt(Str::random(64))]);
            // if this is the first user, give them admin as well.
            if (1 === User::count()) {
                $roleObject = Role::query()->where('name', 'owner')->first();
                $user->roles()->attach($roleObject);
            }
        }
        if (true === $user->blocked) {
            Log::channel('audit')->warning(sprintf('OIDC login denied for blocked user "%s".', $email));

            throw new FireflyException('You are not allowed to access this Firefly III installation. Please contact the administrator.');
        }
        // make sure the user gets an administration as well.
        CreatesGroupMemberships::createGroupMembership($user);

        return $user;
    }

    private function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    private function base64UrlDecode(string $data): string
    {
        return (string) base64_decode(strtr($data, '-_', '+/'), true);
    }
}
