@extends('layouts.app')
@section('title', 'Agents & Tools')
@section('content')
<h1>Agents &amp; Tools</h1><p class="sub">17 specialist agents and the integrations available on this deployment.</p>
<div class="panel"><table>
<tr><th>Agent</th><th>Group</th><th>Tools</th><th>Model</th><th>Tasks</th><th>Success</th><th>Findings</th></tr>
@foreach ($agents as $a)
<tr><td><b>{{ $a['title'] }}</b><div class="muted mono">{{ $a['name'] }}</div></td><td>{{ str_replace('_', ' ', $a['group']) }}</td>
<td class="mono">@forelse ($a['tools'] as $tool)<div title="{{ $tool['availability_reason'] ?? '' }}"><span class="{{ !empty($tool['available']) ? '' : 'muted' }}">{{ !empty($tool['available']) ? '●' : '○' }} {{ $tool['name'] ?? $tool }}</span></div>@empty — @endforelse</td><td class="mono muted">{{ $a['model']['provider'] ?? '' }}/{{ $a['model']['model'] ?? '' }}</td>
<td>{{ $a['metrics']['tasks_total'] ?? 0 }}</td><td>{{ isset($a['metrics']['success_rate']) ? round($a['metrics']['success_rate'] * 100).'%' : '—' }}</td><td>{{ $a['metrics']['findings'] ?? 0 }}</td></tr>
@endforeach
</table></div>
<div class="panel"><h2>Integrations</h2><table><tr><th>Tool</th><th>Action class</th><th>Status</th><th>Detail</th></tr>
@foreach ($tools as $t)
<tr><td class="mono">{{ $t['name'] }}</td><td>{{ $t['action_class'] }}</td><td>@include('partials.badge', ['v' => $t['available'] ? 'ok' : 'skipped'])</td><td class="muted">{{ $t['available'] ? '' : $t['availability_reason'] }}</td></tr>
@endforeach
</table></div>
@endsection
