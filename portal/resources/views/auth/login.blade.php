@extends('layouts.bare')
@section('content')
<form class="login" method="post" action="{{ url('/login') }}">
  @csrf
  <div class="brand" style="padding:0 0 16px"><b>REDFORGE AI</b><small>OPERATIONS PORTAL</small></div>
  @if ($errors->any())<div class="flash err">{{ $errors->first() }}</div>@endif
  <label for="username">Username</label><input id="username" name="username" value="{{ old('username') }}" autocomplete="username" required autofocus>
  <label for="password">Password</label><input id="password" type="password" name="password" autocomplete="current-password" required>
  <p style="margin-top:18px"><button class="btn" style="width:100%">Sign in</button></p>
  <p class="notice">Authorised personnel only. Accounts and roles are managed by the REDFORGE API; every action is audited.</p>
</form>
@endsection
