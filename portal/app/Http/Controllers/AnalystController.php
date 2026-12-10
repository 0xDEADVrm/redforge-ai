<?php

namespace App\Http\Controllers;

use App\Services\RedforgeClient;
use Illuminate\Http\Request;

/** Mission analyst chat. Read-only: forwards questions to the API's grounded assistant. */
class AnalystController extends Controller
{
    private const KEEP = 8;

    private function key(string $id): string
    {
        return 'analyst.'.preg_replace('/[^0-9a-zA-Z]/', '', $id);
    }

    public function show(Request $request, RedforgeClient $api, string $id)
    {
        return view('missions.analyst', [
            'm' => $api->get("/api/missions/{$id}"),
            'turns' => $request->session()->get($this->key($id), []),
        ]);
    }

    public function ask(Request $request, RedforgeClient $api, string $id)
    {
        $data = $request->validate(['question' => ['required', 'string', 'max:2000']]);
        $turns = $request->session()->get($this->key($id), []);
        $history = array_map(fn ($t) => ['role' => $t['role'], 'content' => mb_substr($t['content'], 0, 6000)],
            array_slice($turns, -6));
        $reply = $api->post("/api/missions/{$id}/assistant", ['question' => $data['question'], 'history' => $history]);
        $turns[] = ['role' => 'user', 'content' => $data['question']];
        $turns[] = ['role' => 'assistant', 'content' => $reply['answer'] ?? 'AI model unavailable: '.($reply['unavailable_reason'] ?? 'unknown'),
            'reply' => $reply];
        $request->session()->put($this->key($id), array_slice($turns, -self::KEEP * 2));
        return redirect()->route('missions.analyst', $id);
    }

    public function clear(Request $request, string $id)
    {
        $request->session()->forget($this->key($id));
        return redirect()->route('missions.analyst', $id);
    }
}
