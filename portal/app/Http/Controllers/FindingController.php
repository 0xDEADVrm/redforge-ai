<?php

namespace App\Http\Controllers;

use App\Services\RedforgeClient;
use Illuminate\Http\Request;

class FindingController extends Controller
{
    public function index(Request $request, RedforgeClient $api)
    {
        $filters = array_filter($request->only(['mission_id', 'severity', 'status', 'agent', 'q']));
        $findings = collect($api->get('/api/findings', $filters))->sortByDesc('risk_score')->values();
        return view('findings.index', ['findings' => $findings, 'filters' => $filters]);
    }

    public function show(RedforgeClient $api, string $id)
    {
        return view('findings.show', ['f' => $api->get("/api/findings/{$id}")]);
    }
}
