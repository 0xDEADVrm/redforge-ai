<?php

namespace App\Http\Controllers;

use App\Services\RedforgeClient;

class PlatformController extends Controller
{
    public function agents(RedforgeClient $api)
    {
        return view('agents.index', ['agents' => $api->get('/api/agents'), 'tools' => $api->get('/api/tools')]);
    }

    public function audit(RedforgeClient $api)
    {
        return view('audit.index', ['records' => array_slice($api->get('/api/audit'), 0, 200), 'verify' => session('audit_verify')]);
    }

    public function verifyAudit(RedforgeClient $api)
    {
        return back()->with('audit_verify', $api->get('/api/audit/verify'));
    }
}
