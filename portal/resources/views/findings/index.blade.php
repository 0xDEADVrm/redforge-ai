@extends('layouts.app')
@section('title', 'Findings')
@section('content')
<h1>Findings</h1><p class="sub">Evidence-backed findings across missions, ranked by risk.</p>
<form class="panel pad row" method="get">
  <input name="q" value="{{ $filters['q'] ?? '' }}" placeholder="Search title / target" style="flex:2">
  <select name="severity" style="flex:1"><option value="">Any severity</option>@foreach (['critical', 'high', 'medium', 'low', 'info'] as $s)<option @selected(($filters['severity'] ?? '') === $s)>{{ $s }}</option>@endforeach</select>
  <select name="status" style="flex:1"><option value="">Any status</option>@foreach (['detected', 'validated', 'not_reproduced', 'false_positive', 'accepted_risk', 'remediated'] as $s)<option @selected(($filters['status'] ?? '') === $s)>{{ $s }}</option>@endforeach</select>
  @if (!empty($filters['mission_id']))<input type="hidden" name="mission_id" value="{{ $filters['mission_id'] }}">@endif
  <button class="btn ghost">Filter</button>
</form>
<div class="panel"><table>
<tr><th>Risk</th><th>Severity</th><th>Finding</th><th>Agent / tool</th><th>Confidence</th><th>Status</th></tr>
@forelse ($findings as $f)
<tr><td class="red"><b>{{ $f['risk_score'] ?? '—' }}</b></td><td>@include('partials.badge', ['v' => $f['severity']])</td>
<td><a href="{{ route('findings.show', $f['id']) }}">{{ $f['title'] }}</a><div class="muted mono">{{ $f['target'] }}</div></td>
<td class="mono">{{ $f['source_agent'] }} / {{ $f['tool'] }}</td><td>{{ round(($f['confidence'] ?? 0) * 100) }}%</td><td>@include('partials.badge', ['v' => $f['status']])</td></tr>
@empty <tr><td colspan="6" class="muted">No findings match.</td></tr> @endforelse
</table></div>
@endsection
