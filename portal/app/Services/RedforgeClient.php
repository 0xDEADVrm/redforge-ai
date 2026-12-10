<?php

namespace App\Services;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;

/**
 * Thin client for the REDFORGE API. All authorisation, scope and approval rules are enforced
 * by the API; the portal only forwards the signed-in user's JWT and never bypasses it.
 */
class RedforgeClient
{
    public function __construct(private ?string $token = null)
    {
        $this->token ??= session('redforge.token');
    }

    public function login(string $username, string $password): array
    {
        return $this->send('post', '/api/auth/login', ['username' => $username, 'password' => $password], auth: false);
    }

    public function get(string $path, array $query = []): mixed
    {
        return $this->send('get', $path, $query);
    }

    public function post(string $path, array $body = []): mixed
    {
        return $this->send('post', $path, $body);
    }

    public function put(string $path, array $body = []): mixed
    {
        return $this->send('put', $path, $body);
    }

    /** Raw response for file downloads (reports, evidence). */
    public function download(string $path): Response
    {
        $res = $this->request()->get($path);
        $this->guard($res);
        return $res;
    }

    private function request(bool $auth = true): PendingRequest
    {
        $req = Http::baseUrl(config('redforge.api_url'))
            ->timeout(config('redforge.timeout'))
            ->acceptJson()
            // Lets the API's login lockout see the real client IP instead of the portal container's.
            ->withHeaders(['X-Forwarded-For' => request()->ip() ?? '']);
        return $auth && $this->token ? $req->withToken($this->token) : $req;
    }

    private function send(string $method, string $path, array $data, bool $auth = true): mixed
    {
        try {
            $res = match ($method) {
                'get' => $this->request($auth)->get($path, $data),
                'put' => $this->request($auth)->put($path, $data ?: (object) []),
                default => $this->request($auth)->post($path, $data ?: (object) []),
            };
        } catch (ConnectionException $e) {
            throw new RedforgeApiException(503, 'REDFORGE API is unreachable: '.$e->getMessage());
        }
        $this->guard($res);
        return $res->json();
    }

    private function guard(Response $res): void
    {
        if ($res->successful()) {
            return;
        }
        $detail = $res->json('detail');
        if (is_array($detail)) {
            $detail = collect($detail)->map(fn ($d) => is_array($d) ? (($d['loc'][1] ?? '').': '.($d['msg'] ?? '')) : $d)->implode('; ');
        }
        throw new RedforgeApiException($res->status(), $detail ?: 'REDFORGE API error '.$res->status());
    }
}
