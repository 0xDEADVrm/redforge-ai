<?php

namespace App\Http\Controllers;

use App\Services\RedforgeApiException;
use App\Services\RedforgeClient;
use Illuminate\Http\Request;

class AuthController extends Controller
{
    public function show()
    {
        return session()->has('redforge.token') ? redirect()->route('dashboard') : view('auth.login');
    }

    public function login(Request $request)
    {
        $data = $request->validate(['username' => 'required|string|max:80', 'password' => 'required|string|max:200']);
        try {
            $res = (new RedforgeClient(token: ''))->login($data['username'], $data['password']);
        } catch (RedforgeApiException $e) {
            $msg = $e->status === 401 ? 'Invalid credentials.' : $e->getMessage();
            return back()->withErrors(['auth' => $msg])->onlyInput('username');
        }
        $request->session()->regenerate();
        session(['redforge.token' => $res['access_token'], 'redforge.user' => $res['user']]);
        return redirect()->intended(route('dashboard'));
    }

    public function logout(Request $request)
    {
        $request->session()->invalidate();
        $request->session()->regenerateToken();
        return redirect()->route('login');
    }
}
