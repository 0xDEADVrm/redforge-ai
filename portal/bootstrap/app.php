<?php

use App\Http\Middleware\EnsureRedforgeSession;
use App\Services\RedforgeApiException;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;
use Illuminate\Http\Request;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        commands: __DIR__.'/../routes/console.php',
        health: '/up',
    )
    ->withMiddleware(function (Middleware $middleware) {
        $middleware->alias(['redforge' => EnsureRedforgeSession::class]);
        // Behind the Caddy reverse proxy (public deployment) trust X-Forwarded-* so URLs and cookies use HTTPS.
        if ($proxies = env('TRUSTED_PROXIES')) {
            $middleware->trustProxies(at: $proxies === '*' ? '*' : explode(',', $proxies));
        }
    })
    ->withExceptions(function (Exceptions $exceptions) {
        $exceptions->render(function (RedforgeApiException $e, Request $request) {
            if ($e->status === 401) {
                $request->session()->forget(['redforge.token', 'redforge.user']);
                return redirect()->route('login')->withErrors(['auth' => 'Session expired. Sign in again.']);
            }
            if ($request->isMethod('get')) {
                return response()->view('error', ['status' => $e->status, 'message' => $e->getMessage()], $e->status >= 500 ? 502 : $e->status);
            }
            return back()->withErrors(['api' => $e->getMessage()])->withInput();
        });
    })->create();
