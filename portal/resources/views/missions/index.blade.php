@extends('layouts.app')
@section('title', 'Missions')
@section('content')
<div class="row"><div><h1>Missions</h1><p class="sub">Agent runs inside approved engagements.</p></div><a class="btn right" href="{{ route('missions.create') }}">New mission</a></div>
<div class="panel"><table>
<tr><th>Mission</th><th>Engagement</th><th>Status</th><th>Created by</th><th>Created</th></tr>
@forelse ($missions as $m)
<tr><td><a href="{{ route('missions.show', $m['id']) }}">{{ $m['name'] }}</a></td>
<td>{{ $m['client'] ?? '' }} · {{ $m['engagement_name'] ?? $m['engagement_id'] }}</td>
<td>@include('partials.badge', ['v' => $m['status']])</td><td>{{ $m['created_by'] ?? '' }}</td><td class="mono muted">{{ $m['created_at'] }}</td></tr>
@empty <tr><td colspan="5" class="muted">No missions.</td></tr> @endforelse
</table></div>
@endsection
