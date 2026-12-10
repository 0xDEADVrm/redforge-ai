<?php

namespace App\Http\Controllers;

use App\Services\RedforgeClient;
use Illuminate\Http\Request;

class MissionController extends Controller
{
    private const CONTROLS = ['start', 'resume', 'cancel'];

    public function index(RedforgeClient $api)
    {
        return view('missions.index', ['missions' => $api->get('/api/missions')]);
    }

    public function create(RedforgeClient $api)
    {
        $engagements = collect($api->get('/api/engagements'))->where('status', 'approved')->values();
        return view('missions.create', ['engagements' => $engagements]);
    }

    public function store(Request $request, RedforgeClient $api)
    {
        $data = $request->validate([
            'engagement_id' => 'required|string|max:64',
            'name' => 'required|string|max:200',
            'objective' => 'nullable|string|max:2000',
            'options' => 'nullable|json',
        ]);
        $m = $api->post('/api/missions', [
            'engagement_id' => $data['engagement_id'],
            'name' => $data['name'],
            'objective' => $data['objective'] ?? '',
            'options' => json_decode($data['options'] ?: '{}', true) ?: (object) [],
        ]);
        return redirect()->route('missions.show', $m['id'])->with('status', 'Mission created. Start it when ready.');
    }

    public function show(RedforgeClient $api, string $id)
    {
        return view('missions.show', [
            'm' => $api->get("/api/missions/{$id}"),
            'tasks' => $api->get("/api/missions/{$id}/tasks"),
            'findings' => $api->get('/api/findings', ['mission_id' => $id]),
            'reports' => $api->get("/api/missions/{$id}/reports"),
        ]);
    }

    public function control(RedforgeClient $api, string $id, string $action)
    {
        abort_unless(in_array($action, self::CONTROLS, true), 404);
        $m = $api->post("/api/missions/{$id}/{$action}");
        return back()->with('status', 'Mission '.($m['status'] ?? $action).'.');
    }

    public function retryTask(RedforgeClient $api, string $id, string $task)
    {
        $api->post("/api/missions/{$id}/tasks/{$task}/retry");
        return back()->with('status', 'Task queued for retry.');
    }

    public function generateReport(RedforgeClient $api, string $id)
    {
        $r = $api->post("/api/missions/{$id}/report");
        $msg = 'Report generated: '.$r['html'].($r['pdf'] ? ' and '.$r['pdf'] : ' (PDF unavailable: '.($r['pdf_unavailable_reason'] ?? 'unknown').')');
        return back()->with('status', $msg);
    }

    public function downloadReport(RedforgeClient $api, string $id, string $name)
    {
        abort_unless(preg_match('/^report-[0-9TZ]+\.(html|pdf)$/', $name), 404);
        $res = $api->download("/api/missions/{$id}/reports/{$name}");
        return response($res->body(), 200, [
            'Content-Type' => $res->header('Content-Type') ?: 'application/octet-stream',
            'Content-Disposition' => 'attachment; filename="'.$name.'"',
        ]);
    }
}
