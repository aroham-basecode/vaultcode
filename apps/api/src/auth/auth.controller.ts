import { BadRequestException, Body, Controller, Post } from '@nestjs/common';
import { AuthService } from './auth.service';
import { LoginDto } from './dto/login.dto';
import { RegisterDto } from './dto/register.dto';

function validateCredentials(body: LoginDto, registering = false) {
  if (!body || typeof body.email !== 'string' || typeof body.password !== 'string' ||
      !body.password || body.email.trim().length > 255 || !body.email.trim()) {
    throw new BadRequestException('Valid email and password required');
  }
  if (registering && (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(body.email.trim()) ||
      Array.from(body.password).length < 12 || Buffer.byteLength(body.password) > 72)) {
    throw new BadRequestException('Enter a valid email and a password of at least 12 characters and at most 72 UTF-8 bytes');
  }
}

@Controller('auth')
export class AuthController {
  constructor(private readonly auth: AuthService) {}

  @Post('register')
  async register(@Body() body: RegisterDto) {
    validateCredentials(body, true);
    return this.auth.register(body.email, body.password);
  }

  @Post('login')
  async login(@Body() body: LoginDto) {
    validateCredentials(body);
    return this.auth.login(body.email, body.password);
  }
}
