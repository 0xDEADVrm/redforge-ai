@extends('layouts.app')
@section('title', 'Analyst · '.$m['name'])
@section('content')
@php
  $cite = function (string $text, array $valid): string {
      $html = nl2br(e($text));
      return preg_replace_callback('/\[([FEA]):([0-9a-zA-Z]{6,32})\]/', function ($mm) use ($valid) {
          $k = $mm[1].':'.$mm[2];
          return '<span class="cite'.(in_array($k, $valid, true) ? '' : ' bad').'">'.$k.'</span>';
      }, $html);
  };
@endphp
<div class="row"><h1>Mission analyst</h1>
  <div class="row right">
    <a class="btn ghost sm" href="{{ route('missions.show', $m['id']) }}">← {{ $m['name'] }}</a>
    <form method="post" action="{{ route('missions.analyst.clear', $m['id']) }}">@csrf<button class="btn ghost sm">Clear</button></form>
  </div>
</div>
<p class="sub">Read-only. Answers come only from this mission's findings, evidence, assets, CVE and ATT&amp;CK data, with record IDs you can check. It cannot run tools, start scans or approve anything.</p>

<div class="panel chat">
  @forelse ($turns as $t)
    @if ($t['role'] === 'user')
      <div class="msg user">{{ $t['content'] }}</div>
    @else
      @php $r = $t['reply'] ?? []; $valid = array_map(fn ($c) => strtoupper($c['type'][0]).':'.$c['id'], $r['citations'] ?? []); @endphp
      <div class="msg bot {{ ($r['available'] ?? false) ? '' : 'warn' }}">
        @if ($r['available'] ?? false)
          {!! $cite($t['content'], $valid) !!}
        @else
          <strong>No AI answer.</strong> The model is unavailable ({{ $r['unavailable_reason'] ?? 'unknown' }}); nothing was generated. An admin can configure the "analyst" route under Agents &amp; Tools / the command center's AI Model Configuration.
        @endif
        @if (!empty($r['note']))<div class="muted">{{ $r['note'] }}</div>@endif
        @if (!empty($r['citations']))
          <div class="sources"><div class="muted">{{ ($r['available'] ?? false) ? 'Cited records' : 'Most relevant stored records' }}</div>
            @foreach ($r['citations'] as $c)
              <div><span class="mono">{{ strtoupper($c['type'][0]) }}:{{ $c['id'] }}</span>
                @isset($c['severity']) @include('partials.badge', ['v' => $c['severity']]) @endisset
                {{ $c['title'] ?? $c['description'] ?? $c['identifier'] ?? '' }} <span class="muted">{{ $c['target'] ?? '' }}</span></div>
            @endforeach
          </div>
        @endif
        @if (!empty($r['invalid_citations']))<div class="muted warn-text">Not in mission records (ignore): {{ implode(', ', $r['invalid_citations']) }}</div>@endif
        @if (!empty($r['model']))<div class="muted small">{{ $r['provider'] }}/{{ $r['model'] }}</div>@endif
      </div>
    @endif
  @empty
    <p class="muted">Try: “What is the riskiest finding and why?”, “Explain the CVEs and how to fix them”, “Write a short executive summary”.</p>
  @endforelse
  <form method="post" action="{{ route('missions.analyst.ask', $m['id']) }}" class="ask">@csrf
    <input name="question" maxlength="2000" required placeholder="Ask about this mission…" value="{{ old('question') }}" autofocus>
    <button class="btn">Ask</button>
  </form>
</div>
@endsection
