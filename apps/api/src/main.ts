import { NestFactory } from '@nestjs/core';
import { rateLimit } from 'express-rate-limit';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { AppModule } from './app.module';

function buildDatabaseUrlFromParts() {
  const host = process.env.DB_HOST;
  const db = process.env.DB_NAME;
  const user = process.env.DB_USER;
  const password = process.env.DB_PASSWORD;
  const port = process.env.DB_PORT ?? '3306';

  if (!host || !db || !user || password == null) return null;
  return `mysql://${encodeURIComponent(user)}:${encodeURIComponent(password)}@${host}:${port}/${db}`;
}

async function bootstrap() {
  const built = buildDatabaseUrlFromParts();
  if (built) process.env.DATABASE_URL = built;

  const app = await NestFactory.create<NestExpressApplication>(AppModule);

  app.disable('x-powered-by');
  app.use((_req: unknown, res: import('express').Response, next: () => void) => {
    res.set({ 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
    next();
  });
  const origins = (process.env.CORS_ORIGIN ||
    'https://vault.arohamtech.com,http://localhost:3000,http://127.0.0.1:3000')
    .split(',').map(origin => origin.trim());
  app.enableCors({ origin: origins });
  app.use('/auth', rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 20,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skipSuccessfulRequests: true,
    message: { message: 'Too many authentication attempts. Try again later.' },
  }));
  app.use('/auth/register', rateLimit({
    windowMs: 60 * 60 * 1000,
    limit: 10,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
  }));
  await app.listen(process.env.PORT ? Number(process.env.PORT) : 4000, process.env.BIND_HOST || '0.0.0.0');
}
bootstrap();
