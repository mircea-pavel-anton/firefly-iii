<?php

/**
 * OidcController.php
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

namespace FireflyIII\Http\Controllers\Auth;

use FireflyIII\Events\Security\User\UserSuccessfullyLoggedIn;
use FireflyIII\Exceptions\FireflyException;
use FireflyIII\Http\Controllers\Controller;
use FireflyIII\Support\Authentication\OidcService;
use FireflyIII\Support\Facades\Steam;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Log;

/**
 * Class OidcController
 *
 * Handles the browser-facing part of the OIDC authorization code flow. On a
 * successful callback the user is logged into the regular "web" session
 * guard, so everything downstream (middleware, Passport token management,
 * preferences) behaves exactly as with a local login.
 */
final class OidcController extends Controller
{
    public function __construct()
    {
        parent::__construct();
        $this->middleware(static function ($request, $next) {
            if (!OidcService::enabled()) {
                abort(404);
            }

            return $next($request);
        });
    }

    /**
     * Send the user to the identity provider.
     */
    public function redirect(OidcService $service): RedirectResponse
    {
        Log::channel('audit')->info('Redirecting user to the OIDC identity provider.');

        try {
            $url = $service->getAuthorizationUrl();
        } catch (FireflyException $e) {
            Log::error(sprintf('Could not start OIDC login: %s', $e->getMessage()));

            return redirect(route('login'))->withErrors(['email' => $e->getMessage()]);
        }

        return redirect()->away($url);
    }

    /**
     * Handle the return from the identity provider.
     */
    public function callback(Request $request, OidcService $service): RedirectResponse
    {
        try {
            $user = $service->handleCallback($request);
        } catch (FireflyException $e) {
            Log::channel('audit')->warning(sprintf('OIDC login failed: %s', $e->getMessage()));

            return redirect(route('login'))->withErrors(['email' => $e->getMessage()]);
        }

        Auth::guard('web')->login($user);
        $request->session()->regenerate();

        Log::channel('audit')->info(sprintf('User "%s" has been logged in through OIDC.', $user->email));
        event(new UserSuccessfullyLoggedIn($user));

        $path    = Steam::getSafeUrl((string) session()->pull('url.intended', route('index')), route('index'));

        return redirect()->to($path);
    }
}
