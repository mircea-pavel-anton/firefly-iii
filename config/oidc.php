<?php

/**
 * oidc.php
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

return [
    /*
    |--------------------------------------------------------------------------
    | OpenID Connect (OIDC) single sign-on
    |--------------------------------------------------------------------------
    |
    | Firefly III can authenticate users against any OIDC-compatible identity
    | provider (Keycloak, Authentik, Authelia, Zitadel, etc.) using the
    | authorization code flow with PKCE. The provider must support OIDC
    | discovery: {issuer}/.well-known/openid-configuration must resolve.
    |
    | OIDC only affects interactive (web) logins. The API keeps using
    | Laravel Passport: personal access tokens and OAuth clients continue
    | to work unchanged.
    |
    */

    // Master switch. OIDC is only active when enabled AND issuer + client_id are set.
    'enabled'           => filter_var(env('OIDC_ENABLED', false), FILTER_VALIDATE_BOOL),

    // Issuer URL, e.g. https://keycloak.example.com/realms/my-realm
    'issuer'            => env_default_when_empty(env('OIDC_ISSUER'), ''),

    // Client credentials, as registered with the identity provider.
    // The redirect URI to register is: {APP_URL}/oidc/callback
    'client_id'         => env_default_when_empty(env('OIDC_CLIENT_ID'), ''),
    'client_secret'     => env_default_when_empty(env('OIDC_CLIENT_SECRET'), ''),

    // How to authenticate against the token endpoint.
    // Supported: "client_secret_basic" (default), "client_secret_post".
    'token_auth_method' => env_default_when_empty(env('OIDC_TOKEN_AUTH_METHOD'), 'client_secret_basic'),

    // Scopes to request. "openid" is always required.
    'scopes'            => env_default_when_empty(env('OIDC_SCOPES'), 'openid profile email'),

    // The claim that holds the user's email address. Firefly III matches
    // (and creates) users by email address.
    'email_claim'       => env_default_when_empty(env('OIDC_EMAIL_CLAIM'), 'email'),

    // Automatically create a Firefly III user on first OIDC login.
    // The first user ever created gets the "owner" role.
    'auto_create_users' => filter_var(env('OIDC_AUTO_CREATE_USERS', true), FILTER_VALIDATE_BOOL),

    // When logging out of Firefly III, also end the session at the identity
    // provider (RP-initiated logout via the discovered end_session_endpoint).
    'logout'            => filter_var(env('OIDC_LOGOUT', true), FILTER_VALIDATE_BOOL),

    // Label of the single sign-on button on the login page.
    'button_text'       => env_default_when_empty(env('OIDC_BUTTON_TEXT'), 'Sign in with OpenID Connect'),
];
