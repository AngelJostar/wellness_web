<?php

namespace App\Http\Controllers\Api;

use App\Actions\Fortify\CreateNewUser;
use App\Http\Controllers\Controller;
use App\Models\User;
use Illuminate\Auth\Events\Registered;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\ValidationException;
use Laravel\Fortify\Contracts\TwoFactorAuthenticationProvider;
use Laravel\Fortify\Fortify;

class AuthController extends Controller
{
    public function register(Request $request, CreateNewUser $creator): JsonResponse
    {
        $input = $request->validate([
            'name' => ['required', 'string', 'max:255'],
            'email' => ['required', 'string', 'email', 'max:255'],
            'password' => ['required', 'string', 'max:255'],
            'password_confirmation' => ['required', 'string', 'max:255'],
            'device_name' => ['required', 'string', 'max:100'],
        ]);

        $input['email'] = strtolower($input['email']);
        $user = $creator->create($input);
        event(new Registered($user));

        return $this->session($user, $input['device_name'], 201);
    }

    public function login(Request $request, TwoFactorAuthenticationProvider $twoFactor): JsonResponse
    {
        $input = $request->validate([
            'email' => ['required', 'string', 'email', 'max:255'],
            'password' => ['required', 'string', 'max:255'],
            'device_name' => ['required', 'string', 'max:100'],
            'code' => ['nullable', 'string', 'regex:/^[0-9]{6}$/'],
        ]);

        $user = User::where('email', strtolower($input['email']))->first();

        if (! $user || ! Hash::check($input['password'], $user->password)) {
            throw ValidationException::withMessages([
                'email' => ['El correo o la contraseña son incorrectos.'],
            ]);
        }

        if ($user->two_factor_secret && (! Fortify::confirmsTwoFactorAuthentication() || $user->two_factor_confirmed_at)) {
            if (empty($input['code'])) {
                return response()->json([
                    'message' => 'Ingresa el código de tu aplicación de autenticación.',
                    'two_factor_required' => true,
                ], 422);
            }

            if (! $twoFactor->verify(decrypt($user->two_factor_secret), $input['code'])) {
                throw ValidationException::withMessages([
                    'code' => ['El código de verificación no es válido.'],
                ]);
            }
        }

        if (Hash::needsRehash($user->password)) {
            $user->forceFill(['password' => Hash::make($input['password'])])->save();
        }

        return $this->session($user, $input['device_name']);
    }

    public function user(Request $request): JsonResponse
    {
        return response()->json(['user' => $request->user()]);
    }

    public function logout(Request $request): Response
    {
        $request->user()->currentAccessToken()->delete();

        return response()->noContent();
    }

    private function session(User $user, string $deviceName, int $status = 200): JsonResponse
    {
        $expiresAt = now()->addDays(30);
        $token = $user->createToken($deviceName, ['*'], $expiresAt);

        return response()->json([
            'user' => $user,
            'token' => $token->plainTextToken,
            'token_type' => 'Bearer',
            'expires_at' => $expiresAt->toIso8601String(),
        ], $status)->header('Cache-Control', 'no-store');
    }
}
