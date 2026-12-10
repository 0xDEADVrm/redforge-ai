<?php

use App\Http\Controllers\ApprovalController;
use App\Http\Controllers\AuthController;
use App\Http\Controllers\DashboardController;
use App\Http\Controllers\EngagementController;
use App\Http\Controllers\FindingController;
use App\Http\Controllers\AnalystController;
use App\Http\Controllers\MissionController;
use App\Http\Controllers\PlatformController;
use Illuminate\Support\Facades\Route;

Route::get('/login', [AuthController::class, 'show'])->name('login');
Route::post('/login', [AuthController::class, 'login'])->middleware('throttle:10,1');
Route::post('/logout', [AuthController::class, 'logout'])->name('logout');

Route::middleware('redforge')->group(function () {
    Route::get('/', DashboardController::class)->name('dashboard');

    Route::get('/engagements', [EngagementController::class, 'index'])->name('engagements.index');
    Route::get('/engagements/{id}', [EngagementController::class, 'show'])->name('engagements.show');
    Route::post('/engagements/{id}/decision', [EngagementController::class, 'decide'])->name('engagements.decide');
    Route::post('/engagements/{id}/capabilities', [EngagementController::class, 'capabilities'])->name('engagements.capabilities');
    Route::post('/engagements/{id}/check-scope', [EngagementController::class, 'checkScope'])->name('engagements.check-scope');

    Route::get('/missions', [MissionController::class, 'index'])->name('missions.index');
    Route::get('/missions/new', [MissionController::class, 'create'])->name('missions.create');
    Route::post('/missions', [MissionController::class, 'store'])->name('missions.store');
    Route::get('/missions/{id}/analyst', [AnalystController::class, 'show'])->name('missions.analyst');
    Route::post('/missions/{id}/analyst', [AnalystController::class, 'ask'])->name('missions.analyst.ask');
    Route::post('/missions/{id}/analyst/clear', [AnalystController::class, 'clear'])->name('missions.analyst.clear');
    Route::get('/missions/{id}', [MissionController::class, 'show'])->name('missions.show');
    Route::post('/missions/{id}/control/{action}', [MissionController::class, 'control'])->name('missions.control');
    Route::post('/missions/{id}/tasks/{task}/retry', [MissionController::class, 'retryTask'])->name('missions.retry');
    Route::post('/missions/{id}/report', [MissionController::class, 'generateReport'])->name('missions.report');
    Route::get('/missions/{id}/reports/{name}', [MissionController::class, 'downloadReport'])->name('missions.report.download');

    Route::get('/findings', [FindingController::class, 'index'])->name('findings.index');
    Route::get('/findings/{id}', [FindingController::class, 'show'])->name('findings.show');

    Route::get('/approvals', [ApprovalController::class, 'index'])->name('approvals.index');
    Route::post('/approvals/{id}/decision', [ApprovalController::class, 'decide'])->name('approvals.decide');

    Route::get('/agents', [PlatformController::class, 'agents'])->name('agents.index');
    Route::get('/audit', [PlatformController::class, 'audit'])->name('audit.index');
    Route::post('/audit/verify', [PlatformController::class, 'verifyAudit'])->name('audit.verify');
});
