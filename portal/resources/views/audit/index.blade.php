@extends('layouts.app')
@section('title', 'Audit Log')
@section('content')
<div class="row"><div><h1>Audit Log</h1><p class="sub">Append-only, hash-chained record of every action. Showing the latest 200 entries.</p></div>
<form class="right" method="post" action="{{ route('audit.verify') }}">@csrf<button class="btn">Verify chain</button></form></div>
@if ($verify)
  <div class="flash {{ $verify['valid'] ? 'ok' : 'err' }}">Chain {{ $verify['valid'] ? 'intact' : 'BROKEN' }}: {{ $verify['records_checked'] ?? 0 }} records checked
    @if (!$verify['valid']) · first bad record: {{ $verify['broken_at_seq'] ?? '?' }} @endif
    <div class="mono muted">head {{ $verify['head'] ?? '' }}</div></div>
@endif
<div class="panel"><table><tr><th>#</th><th>Time</th><th>Actor</th><th>Action</th><th>Object</th><th>Hash</th></tr>
@foreach ($records as $r)
<tr><td class="muted">{{ $r['seq'] }}</td><td class="mono muted">{{ substr($r['ts'], 0, 19) }}</td><td>{{ $r['actor'] }}</td><td class="mono">{{ $r['action'] }}</td>
<td class="mono muted">{{ $r['object_type'] }} {{ \Illuminate\Support\Str::limit($r['object_id'] ?? '', 12, '') }}</td><td class="mono muted">{{ substr($r['hash'], 0, 16) }}…</td></tr>
@endforeach
</table></div>
@endsection
