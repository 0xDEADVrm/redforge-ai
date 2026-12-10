<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;

class EnsureRedforgeSession
{
    public function handle(Request $request, Closure $next)
    {
        if (! $request->session()->has('redforge.token')) {
            return redirect()->route('login');
        }
        return $next($request);
    }
}
