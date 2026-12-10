@extends(session()->has('redforge.token') ? 'layouts.app' : 'layouts.bare')
@section('title', 'Error')
@section('content')
<h1>Request refused <span class="muted">({{ $status }})</span></h1>
<p class="sub">The REDFORGE API rejected this request. Its rules (scope, roles, approvals) always take precedence over the portal.</p>
<div class="panel pad mono">{{ $message }}</div>
<a class="btn ghost" href="{{ url()->previous() }}">Back</a>
@endsection
