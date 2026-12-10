<?php

namespace Tests\Feature;

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

class PortalTest extends TestCase
{
    private const API = 'http://redforge.test';

    private function signedIn(string $role = 'operator'): static
    {
        return $this->withSession([
            'redforge.token' => 'jwt-token',
            'redforge.user' => ['username' => 'alice', 'role' => $role],
        ]);
    }

    public function test_guests_are_redirected_to_login(): void
    {
        $this->get('/')->assertRedirect('/login');
        $this->get('/missions')->assertRedirect('/login');
    }

    public function test_login_page_renders(): void
    {
        $this->get('/login')->assertOk()->assertSee('OPERATIONS PORTAL');
    }

    public function test_login_stores_api_token_in_session(): void
    {
        Http::fake([self::API.'/api/auth/login' => Http::response([
            'access_token' => 'abc.def', 'user' => ['username' => 'alice', 'role' => 'operator'],
        ])]);

        $this->post('/login', ['username' => 'alice', 'password' => 'alice-password-123'])
            ->assertRedirect(route('dashboard'))
            ->assertSessionHas('redforge.token', 'abc.def');

        Http::assertSent(fn (Request $r) => $r->url() === self::API.'/api/auth/login' && $r['username'] === 'alice');
    }

    public function test_invalid_credentials_show_error(): void
    {
        Http::fake([self::API.'/api/auth/login' => Http::response(['detail' => 'invalid credentials'], 401)]);
        $this->post('/login', ['username' => 'alice', 'password' => 'wrong-password'])
            ->assertSessionHasErrors('auth')
            ->assertSessionMissing('redforge.token');
    }

    public function test_dashboard_renders_overview_with_bearer_token(): void
    {
        Http::fake([
            self::API.'/api/overview' => Http::response([
                'active_engagements' => 1, 'running_tasks' => 2, 'validated' => 1, 'kev' => 0, 'pending_approvals' => 1,
                'findings_by_severity' => ['high' => 3, 'low' => 1],
                'top_risks' => [['id' => 'f1', 'title' => 'Git metadata exposed', 'severity' => 'high', 'status' => 'validated', 'risk_score' => 48.9]],
            ]),
            self::API.'/api/missions' => Http::response([['id' => 'm1', 'name' => 'Sweep', 'status' => 'completed', 'created_at' => now()->toIso8601String()]]),
        ]);

        $this->signedIn()->get('/')->assertOk()->assertSee('Git metadata exposed')->assertSee('48.9')->assertSee('Sweep');
        Http::assertSent(fn (Request $r) => $r->hasHeader('Authorization', 'Bearer jwt-token'));
    }

    public function test_expired_token_logs_out(): void
    {
        Http::fake([self::API.'/*' => Http::response(['detail' => 'token expired'], 401)]);
        $this->signedIn()->get('/missions')->assertRedirect('/login')->assertSessionMissing('redforge.token');
    }

    public function test_api_refusal_is_shown_not_hidden(): void
    {
        Http::fake([self::API.'/api/approvals/a1/decision' => Http::response(['detail' => 'the mission creator cannot approve its own validation'], 403)]);
        $this->signedIn('approver')->from('/approvals')
            ->post('/approvals/a1/decision', ['approve' => 1, 'comment' => 'ok'])
            ->assertRedirect('/approvals')
            ->assertSessionHasErrors(['api' => 'the mission creator cannot approve its own validation']);
    }

    public function test_approval_decision_is_forwarded(): void
    {
        Http::fake([self::API.'/api/approvals/a1/decision' => Http::response(['status' => 'approved'])]);
        $this->signedIn('approver')->from('/approvals')
            ->post('/approvals/a1/decision', ['approve' => 1, 'comment' => 'within RoE'])
            ->assertRedirect('/approvals')->assertSessionHas('status');
        Http::assertSent(fn (Request $r) => $r->method() === 'POST' && $r['approve'] === true && $r['comment'] === 'within RoE');
    }

    public function test_mission_page_lists_tasks_findings_and_unavailable_integrations(): void
    {
        Http::fake([
            self::API.'/api/missions/m1/tasks' => Http::response([
                ['id' => 't1', 'phase' => 20, 'agent' => 'web_security', 'action' => 'assess', 'status' => 'partial', 'attempts' => 1, 'max_attempts' => 3,
                 'error' => null, 'rationale' => 'OWASP review', 'result' => ['unavailable' => [['integration' => 'zap_baseline', 'reason' => 'not configured']]]],
            ]),
            self::API.'/api/missions/m1/reports' => Http::response(['report-20261210T001851Z.pdf']),
            self::API.'/api/missions/m1' => Http::response(['id' => 'm1', 'name' => 'Sweep', 'status' => 'completed', 'objective' => 'Lab']),
            self::API.'/api/findings*' => Http::response([['id' => 'f1', 'title' => 'Missing CSP', 'severity' => 'low', 'risk_score' => 14.4]]),
        ]);

        $this->signedIn()->get('/missions/m1')->assertOk()
            ->assertSee('web_security')->assertSee('zap_baseline')->assertSee('Missing CSP')->assertSee('report-20261210T001851Z.pdf');
    }

    public function test_agents_page_renders_tool_objects(): void
    {
        Http::fake([
            self::API.'/api/agents' => Http::response([[
                'name' => 'osint', 'title' => 'OSINT Intelligence Agent', 'group' => 'recon_intel',
                'tools' => [['name' => 'subfinder', 'available' => false, 'availability_reason' => 'binary not found']],
                'model' => ['provider' => 'ollama', 'model' => 'qwen3:8b'], 'metrics' => ['tasks_total' => 2, 'success_rate' => 0.5, 'findings' => 1],
            ]]),
            self::API.'/api/tools' => Http::response([['name' => 'subfinder', 'action_class' => 'passive', 'available' => false, 'availability_reason' => 'binary not found']]),
        ]);
        $this->signedIn()->get('/agents')->assertOk()->assertSee('OSINT Intelligence Agent')->assertSee('subfinder')->assertSee('binary not found')->assertSee('50%');
    }

    public function test_unknown_mission_control_action_is_rejected(): void
    {
        Http::fake();
        $this->signedIn()->post('/missions/m1/control/destroy')->assertNotFound();
        Http::assertNothingSent();
    }

    public function test_report_download_rejects_path_traversal(): void
    {
        Http::fake();
        $this->signedIn()->get('/missions/m1/reports/..%2F..%2Fetc%2Fpasswd')->assertNotFound();
        Http::assertNothingSent();
    }

    public function test_csrf_is_enforced_outside_tests(): void
    {
        $this->assertTrue(in_array(\Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class,
            app(\Illuminate\Foundation\Http\Kernel::class)->getMiddlewareGroups()['web'] ?? [], true));
    }

    public function test_analyst_answer_is_escaped_and_citations_checked(): void
    {
        Http::fake([
            self::API.'/api/missions/m1/assistant' => Http::response([
                'available' => true, 'answer' => "Git leak [F:abc12345] <script>x</script> and [F:ffffffff]",
                'model' => 'qwen3:14b', 'provider' => 'ollama', 'unavailable_reason' => null, 'note' => null,
                'citations' => [['type' => 'finding', 'id' => 'abc12345', 'title' => 'Git metadata exposed', 'severity' => 'high', 'target' => 'http://10.0.0.5/']],
                'invalid_citations' => ['F:ffffffff'], 'context' => ['findings' => 1, 'evidence' => 0, 'assets' => 0]]),
            self::API.'/api/missions/m1' => Http::response(['id' => 'm1', 'name' => 'Lab run', 'status' => 'completed']),
        ]);
        $this->signedIn()->post('/missions/m1/analyst', ['question' => 'Riskiest finding?'])
            ->assertRedirect('/missions/m1/analyst');
        Http::assertSent(fn (Request $r) => str_ends_with($r->url(), '/assistant')
            && $r['question'] === 'Riskiest finding?' && $r->hasHeader('Authorization', 'Bearer jwt-token'));
        $page = $this->get('/missions/m1/analyst')->assertOk();
        $page->assertSee('<span class="cite">F:abc12345</span>', false)
            ->assertSee('<span class="cite bad">F:ffffffff</span>', false)
            ->assertDontSee('<script>x</script>', false)
            ->assertSee('Git metadata exposed');
    }

    public function test_analyst_unavailable_model_is_reported_not_faked(): void
    {
        Http::fake([
            self::API.'/api/missions/m1/assistant' => Http::response([
                'available' => false, 'answer' => null, 'model' => null, 'provider' => null,
                'unavailable_reason' => 'ollama/qwen3:14b: ConnectError', 'note' => null, 'citations' => [],
                'invalid_citations' => [], 'context' => ['findings' => 0, 'evidence' => 0, 'assets' => 0]]),
            self::API.'/api/missions/m1' => Http::response(['id' => 'm1', 'name' => 'Lab run', 'status' => 'completed']),
        ]);
        $this->signedIn()->post('/missions/m1/analyst', ['question' => 'Summary?']);
        $this->get('/missions/m1/analyst')->assertOk()->assertSee('No AI answer.')->assertSee('ConnectError');
    }

    private function engagement(string $status): array
    {
        return ['id' => 'e1', 'name' => 'Lab', 'client' => 'ACME', 'authorization_ref' => 'SOW-1', 'authorized_contact' => 'c@acme.test',
            'starts_at' => '2026-12-01', 'ends_at' => '2026-12-31', 'status' => $status, 'allow_active_recon' => true,
            'allow_active_validation' => false, 'rate_limit_rps' => 5, 'created_by' => 'bob', 'approved_by' => null,
            'authorization_doc_sha256' => null, 'scope' => [],
            'capabilities_effective' => [
                'network_port_scan' => ['enabled' => true, 'setting' => true, 'default' => true, 'explicit' => false,
                    'action_class' => 'active_recon', 'label' => 'Port & service scanning', 'description' => 'nmap',
                    'group' => 'Network', 'blocked_by_class' => false],
                'network_full_port_range' => ['enabled' => false, 'setting' => false, 'default' => false, 'explicit' => false,
                    'action_class' => 'active_recon', 'label' => 'Full port range', 'description' => 'all ports',
                    'group' => 'Network', 'blocked_by_class' => false],
            ]];
    }

    public function test_draft_engagement_shows_approval_form_and_capabilities(): void
    {
        Http::fake([
            self::API.'/api/engagements/e1/missions' => Http::response([]),
            self::API.'/api/engagements/e1' => Http::response($this->engagement('draft')),
        ]);
        $this->signedIn('approver')->get('/engagements/e1')->assertOk()
            ->assertSee('Approve')->assertSee('Port &amp; service scanning', false)
            ->assertSee('Full port range')->assertSee('Enable')->assertSee('Disable');
    }

    public function test_approved_engagement_only_offers_switching_capabilities_off(): void
    {
        Http::fake([
            self::API.'/api/engagements/e1/missions' => Http::response([]),
            self::API.'/api/engagements/e1' => Http::response($this->engagement('approved')),
        ]);
        $page = $this->signedIn()->get('/engagements/e1')->assertOk()->assertSee('Disable');
        $this->assertStringNotContainsString('>Enable<', $page->getContent());
        $this->assertStringNotContainsString('name="approve"', $page->getContent());
    }

    public function test_capability_change_is_sent_as_put_with_reason(): void
    {
        Http::fake([self::API.'/api/engagements/e1/capabilities' => Http::response($this->engagement('approved'))]);
        $this->signedIn()->from('/engagements/e1')
            ->post('/engagements/e1/capabilities', ['key' => 'network_port_scan', 'enable' => '0', 'reason' => 'client request'])
            ->assertRedirect('/engagements/e1');
        Http::assertSent(fn (Request $r) => $r->method() === 'PUT'
            && str_ends_with($r->url(), '/api/engagements/e1/capabilities')
            && $r['capabilities'] === ['network_port_scan' => false] && $r['reason'] === 'client request');
        $this->signedIn()->post('/engagements/e1/capabilities', ['key' => 'Bad Key!', 'enable' => '0', 'reason' => 'x'])
            ->assertSessionHasErrors(['key', 'reason']);
    }
}
