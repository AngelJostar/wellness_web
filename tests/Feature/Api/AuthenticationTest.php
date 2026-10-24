<?php

namespace Tests\Feature\Api;

use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Laravel\Fortify\Contracts\TwoFactorAuthenticationProvider;
use Tests\TestCase;

class AuthenticationTest extends TestCase
{
    use RefreshDatabase;

    public function test_registration_creates_a_shared_user_and_expiring_token(): void
    {
        $response = $this->postJson('/api/register', [
            'name' => 'Wellness User',
            'email' => 'USER@example.com',
            'password' => 'password123',
            'password_confirmation' => 'password123',
            'device_name' => 'Android',
        ])->assertCreated()->assertJsonPath('user.email', 'user@example.com')
            ->assertJsonStructure(['token', 'expires_at', 'user']);

        $this->assertDatabaseHas('users', ['email' => 'user@example.com']);
        $this->assertNotNull(User::first()->tokens()->first()->expires_at);
        $this->withToken($response->json('token'))->getJson('/api/user')
            ->assertOk()->assertJsonPath('user.name', 'Wellness User');
    }

    public function test_registration_rejects_duplicate_emails_and_unconfirmed_passwords(): void
    {
        $user = User::factory()->create();
        $this->postJson('/api/register', [
            'name' => 'Duplicate',
            'email' => $user->email,
            'password' => 'password123',
            'password_confirmation' => 'different',
            'device_name' => 'iPhone',
        ])->assertUnprocessable()->assertJsonValidationErrors(['email', 'password']);
        $this->assertDatabaseCount('personal_access_tokens', 0);
    }

    public function test_a_web_user_can_log_in_from_mobile_without_exposing_secrets(): void
    {
        $user = User::factory()->create();
        $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'password',
            'device_name' => 'iPhone',
        ])->assertOk()->assertJsonPath('user.id', $user->id)
            ->assertJsonMissingPath('user.password')->assertJsonMissingPath('user.two_factor_secret');
    }

    public function test_invalid_credentials_do_not_issue_tokens(): void
    {
        $user = User::factory()->create();
        $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'incorrect',
            'device_name' => 'Android',
        ])->assertUnprocessable()->assertJsonValidationErrors('email');
        $this->assertDatabaseCount('personal_access_tokens', 0);
    }

    public function test_protected_routes_require_a_valid_token(): void
    {
        $this->getJson('/api/user')->assertUnauthorized();
        $this->postJson('/api/logout')->assertUnauthorized();
    }

    public function test_expired_tokens_are_rejected(): void
    {
        $user = User::factory()->create();
        $token = $user->createToken('expired', ['*'], now()->subMinute());
        $this->withToken($token->plainTextToken)->getJson('/api/user')->assertUnauthorized();
    }

    public function test_logout_only_revokes_the_current_device_token(): void
    {
        $user = User::factory()->create();
        $current = $user->createToken('current');
        $other = $user->createToken('other');
        $this->withToken($current->plainTextToken)->postJson('/api/logout')->assertNoContent();
        $this->assertDatabaseMissing('personal_access_tokens', ['id' => $current->accessToken->id]);
        $this->assertDatabaseHas('personal_access_tokens', ['id' => $other->accessToken->id]);
    }

    public function test_mobile_login_cannot_bypass_two_factor_authentication(): void
    {
        $user = User::factory()->withTwoFactor()->create();
        $payload = ['email' => $user->email, 'password' => 'password', 'device_name' => 'Android'];
        $this->postJson('/api/login', $payload)->assertUnprocessable()
            ->assertJsonPath('two_factor_required', true);
        $this->assertDatabaseCount('personal_access_tokens', 0);

        $this->mock(TwoFactorAuthenticationProvider::class, function ($mock) {
            $mock->shouldReceive('verify')->withAnyArgs()->once()->andReturn(false);
        });
        $this->postJson('/api/login', [...$payload, 'code' => '000000'])
            ->assertUnprocessable()->assertJsonValidationErrors('code');
        $this->assertDatabaseCount('personal_access_tokens', 0);
    }

    public function test_valid_two_factor_code_allows_mobile_login(): void
    {
        $user = User::factory()->withTwoFactor()->create();
        $this->mock(TwoFactorAuthenticationProvider::class, function ($mock) {
            $mock->shouldReceive('verify')->withAnyArgs()->once()->andReturn(true);
        });
        $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'password',
            'device_name' => 'Android',
            'code' => '123456',
        ])->assertOk()->assertJsonStructure(['token']);
    }

    public function test_login_is_rate_limited(): void
    {
        for ($attempt = 0; $attempt < 5; $attempt++) {
            $this->postJson('/api/login', [
                'email' => 'missing@example.com',
                'password' => 'wrong',
                'device_name' => 'Android',
            ])->assertUnprocessable();
        }

        $this->postJson('/api/login', [
            'email' => 'missing@example.com',
            'password' => 'wrong',
            'device_name' => 'Android',
        ])->assertTooManyRequests();
    }
}
