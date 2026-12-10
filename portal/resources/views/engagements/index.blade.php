@extends('layouts.app')
@section('title', 'Engagements')
@section('content')
<h1>Engagements</h1><p class="sub">Authorised assessments. Create engagements in the command center; approve them here or there.</p>
<div class="panel"><table>
<tr><th>Name</th><th>Client</th><th>Window</th><th>Active recon</th><th>Validation</th><th>Status</th></tr>
@forelse ($engagements as $e)
<tr><td><a href="{{ route('engagements.show', $e['id']) }}">{{ $e['name'] }}</a><div class="muted mono">{{ $e['authorization_ref'] }}</div></td>
<td>{{ $e['client'] }}</td><td class="mono">{{ substr($e['starts_at'], 0, 10) }} → {{ substr($e['ends_at'], 0, 10) }}</td>
<td>{{ $e['allow_active_recon'] ? 'yes' : 'no' }}</td><td>{{ $e['allow_active_validation'] ? 'yes' : 'no' }}</td>
<td>@include('partials.badge', ['v' => $e['status']])</td></tr>
@empty <tr><td colspan="6" class="muted">No engagements.</td></tr> @endforelse
</table></div>
@endsection
