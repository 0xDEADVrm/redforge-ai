<?php

namespace App\Http\Controllers;

use App\Services\RedforgeClient;
use Illuminate\Http\Request;

class EngagementController extends Controller
{
    public function index(RedforgeClient $api)
    {
        return view('engagements.index', ['engagements' => $api->get('/api/engagements')]);
    }

    public function show(RedforgeClient $api, string $id)
    {
        return view('engagements.show', [
            'e' => $api->get("/api/engagements/{$id}"),
            'missions' => $api->get("/api/engagements/{$id}/missions"),
        ]);
    }

    public function decide(Request $request, RedforgeClient $api, string $id)
    {
        $data = $request->validate(['approve' => 'required|boolean', 'comment' => 'nullable|string|max:2000']);
        $api->post("/api/engagements/{$id}/decision", ['approve' => (bool) $data['approve'], 'comment' => $data['comment'] ?? '']);
        return back()->with('status', $data['approve'] ? 'Engagement approved.' : 'Engagement rejected.');
    }

    public function checkScope(Request $request, RedforgeClient $api, string $id)
    {
        $targets = collect(preg_split('/[\s,]+/', (string) $request->input('targets')))->filter()->take(50)->values()->all();
        $result = $targets ? $api->post("/api/engagements/{$id}/check-scope", $targets) : [];
        return back()->with('scope_check', $result);
    }
}
