<?php

namespace App\Http\Controllers;

use App\Services\RedforgeClient;
use Illuminate\Http\Request;

class ApprovalController extends Controller
{
    public function index(RedforgeClient $api)
    {
        return view('approvals.index', ['approvals' => $api->get('/api/approvals')]);
    }

    public function decide(Request $request, RedforgeClient $api, string $id)
    {
        $data = $request->validate(['approve' => 'required|boolean', 'comment' => 'nullable|string|max:2000']);
        $api->post("/api/approvals/{$id}/decision", ['approve' => (bool) $data['approve'], 'comment' => $data['comment'] ?? '']);
        return back()->with('status', $data['approve'] ? 'Validation approved for the listed targets only.' : 'Validation rejected.');
    }
}
