import { createRequire } from 'node:module';
import { z } from 'zod';
import pino from 'pino';
import { verify, hash } from '@node-rs/argon2';
import { createClient } from 'redis';
import { Registry, collectDefaultMetrics, Counter, Histogram, Gauge } from 'prom-client';
import mongoose, { Schema, model, Types, Error as Error$1 } from 'mongoose';
import { randomBytes, createHash, randomUUID, timingSafeEqual, createHmac, randomInt } from 'crypto';
import cookieParser from 'cookie-parser';
import cors from 'cors';
import express, { Router } from 'express';
import * as helmetModule from 'helmet';
import compression from 'compression';
import { parse } from 'csv-parse/sync';
import multer from 'multer';
import cron from 'node-cron';
import { config } from 'dotenv';

createRequire(import.meta.url);
var __defProp = Object.defineProperty;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __esm = (fn, res, err) => function __init() {
  if (err) throw err[0];
  try {
    return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
  } catch (e) {
    throw err = [e], e;
  }
};
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};

// src/config/env.ts
var env_exports = {};
__export(env_exports, {
  ConfigurationError: () => ConfigurationError,
  cookieSecure: () => cookieSecure,
  envSchema: () => envSchema,
  isProduction: () => isProduction,
  isTest: () => isTest,
  parseEnv: () => parseEnv,
  resolveRedisUrl: () => resolveRedisUrl
});
function parseEnv(source = process.env) {
  const result = envSchema.safeParse(source);
  if (!result.success) {
    const issues = result.error.issues.map((issue) => ({
      path: issue.path.join(".") || "(root)",
      message: issue.message
    }));
    throw new ConfigurationError(issues);
  }
  return result.data;
}
function resolveRedisUrl(env2) {
  if (env2.REDIS_URL) return env2.REDIS_URL;
  const scheme = env2.REDIS_TLS ? "rediss" : "redis";
  const credentials = env2.REDIS_PASSWORD ? `${encodeURIComponent(env2.REDIS_USERNAME || "default")}:${encodeURIComponent(env2.REDIS_PASSWORD)}@` : "";
  return `${scheme}://${credentials}${env2.REDIS_HOST}:${env2.REDIS_PORT ?? 6379}`;
}
var booleanish, commaList, DEV_SESSION_SECRET, envSchema, ConfigurationError, isProduction, isTest, cookieSecure;
var init_env = __esm({
  "src/config/env.ts"() {
    booleanish = z.union([z.boolean(), z.enum(["true", "false", "1", "0", "yes", "no"])]).transform((value) => {
      if (typeof value === "boolean") return value;
      return value === "true" || value === "1" || value === "yes";
    });
    commaList = z.string().default("").transform(
      (value) => value.split(",").map((entry) => entry.trim()).filter(Boolean)
    );
    DEV_SESSION_SECRET = "development-only-session-secret-change-me";
    envSchema = z.object({
      NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
      SERVICE_NAME: z.string().min(1).max(64).default("ams-api"),
      INSTANCE_ID: z.string().min(1).max(128).optional(),
      HOST: z.string().min(1).default("0.0.0.0"),
      PORT: z.coerce.number().int().min(1).max(65535).default(4e3),
      API_BASE_PATH: z.string().regex(/^\/[a-z0-9/_-]*$/, "Must be an absolute path such as /api/v1").default("/api/v1"),
      CORS_ORIGINS: commaList,
      TRUST_PROXY: z.string().default("loopback"),
      LOG_LEVEL: z.enum(["fatal", "error", "warn", "info", "debug", "trace", "silent"]).default("info"),
      LOG_PRETTY: booleanish.default(false),
      MONGODB_URI: z.string().min(1, "MONGODB_URI is required"),
      MONGODB_DB_NAME: z.string().min(1).max(64).default("bwu_ams"),
      MONGODB_MAX_POOL_SIZE: z.coerce.number().int().min(2).max(200).default(20),
      MONGODB_MIN_POOL_SIZE: z.coerce.number().int().min(0).max(50).default(2),
      MONGODB_SERVER_SELECTION_TIMEOUT_MS: z.coerce.number().int().min(500).max(6e4).default(1e4),
      MONGODB_CONNECT_TIMEOUT_MS: z.coerce.number().int().min(500).max(6e4).default(1e4),
      MONGODB_SOCKET_TIMEOUT_MS: z.coerce.number().int().min(1e3).max(3e5).default(45e3),
      MONGODB_TRANSACTIONS: booleanish.default(true),
      REDIS_URL: z.string().optional(),
      REDIS_HOST: z.string().optional(),
      REDIS_PORT: z.coerce.number().int().min(1).max(65535).optional(),
      REDIS_USERNAME: z.string().optional(),
      REDIS_PASSWORD: z.string().optional(),
      REDIS_TLS: booleanish.default(false),
      REDIS_REQUIRED: booleanish.default(false),
      REDIS_KEY_PREFIX: z.string().min(1).max(64).default("ams"),
      REDIS_CONNECT_TIMEOUT_MS: z.coerce.number().int().min(500).max(3e4).default(8e3),
      REDIS_COMMAND_TIMEOUT_MS: z.coerce.number().int().min(200).max(3e4).default(3e3),
      REDIS_MAX_RECONNECT_ATTEMPTS: z.coerce.number().int().min(0).max(100).default(10),
      SESSION_SECRET: z.string().min(32, "SESSION_SECRET must be at least 32 characters").default(DEV_SESSION_SECRET),
      SESSION_COOKIE_NAME: z.string().min(1).max(64).default("ams_sid"),
      CSRF_COOKIE_NAME: z.string().min(1).max(64).default("ams_csrf"),
      COOKIE_DOMAIN: z.string().max(253).optional(),
      MONITORING_ENABLED: z.enum(["true", "false"]).default("true").transform((value) => value === "true"),
      COOKIE_SECURE: booleanish.optional(),
      ARGON2_MEMORY_KIB: z.coerce.number().int().min(8192).max(1048576).default(19456),
      ARGON2_TIME_COST: z.coerce.number().int().min(1).max(10).default(2),
      ARGON2_PARALLELISM: z.coerce.number().int().min(1).max(16).default(1),
      RATE_LIMIT_ENABLED: booleanish.default(true),
      RATE_LIMIT_ANONYMOUS_PER_MINUTE: z.coerce.number().int().min(10).max(1e5).default(120),
      RATE_LIMIT_AUTHENTICATED_PER_MINUTE: z.coerce.number().int().min(10).max(1e5).default(600),
      RATE_LIMIT_LOGIN_ATTEMPTS: z.coerce.number().int().min(3).max(100).default(10),
      REQUEST_BODY_LIMIT_BYTES: z.coerce.number().int().min(1024).max(10485760).default(1048576),
      IMPORT_UPLOAD_LIMIT_BYTES: z.coerce.number().int().min(1024).max(52428800).default(8388608),
      REQUEST_TIMEOUT_MS: z.coerce.number().int().min(1e3).max(3e5).default(3e4),
      CACHE_ENABLED: booleanish.default(true),
      CACHE_DASHBOARD_STUDENT_TTL_SECONDS: z.coerce.number().int().min(30).max(3600).default(180),
      CACHE_DASHBOARD_FACULTY_TTL_SECONDS: z.coerce.number().int().min(30).max(3600).default(120),
      CACHE_ATTENDANCE_SUMMARY_TTL_SECONDS: z.coerce.number().int().min(30).max(3600).default(240),
      CACHE_ACADEMIC_METADATA_TTL_SECONDS: z.coerce.number().int().min(60).max(86400).default(1200),
      CACHE_NOTIFICATION_COUNT_TTL_SECONDS: z.coerce.number().int().min(10).max(600).default(60),
      CACHE_TTL_JITTER_RATIO: z.coerce.number().min(0).max(0.5).default(0.1),
      JOBS_ENABLED: booleanish.default(true),
      JOBS_INLINE: booleanish.default(true),
      JOBS_POLL_INTERVAL_MS: z.coerce.number().int().min(250).max(6e4).default(2e3),
      JOBS_CONCURRENCY: z.coerce.number().int().min(1).max(32).default(4),
      JOBS_LEASE_MS: z.coerce.number().int().min(1e4).max(36e5).default(3e5),
      JOBS_MAX_ATTEMPTS: z.coerce.number().int().min(1).max(20).default(5),
      IMPORT_INLINE_ROW_LIMIT: z.coerce.number().int().min(1).max(1e5).default(500),
      OPENAPI_ENABLED: booleanish.default(true),
      ALLOW_DESTRUCTIVE_SCRIPTS: booleanish.default(false)
    }).superRefine((env2, ctx) => {
      if (env2.NODE_ENV === "production") {
        if (env2.SESSION_SECRET === DEV_SESSION_SECRET) {
          ctx.addIssue({
            code: "custom",
            path: ["SESSION_SECRET"],
            message: "The development session secret must not be used in production"
          });
        }
        if (env2.CORS_ORIGINS.includes("*")) {
          ctx.addIssue({
            code: "custom",
            path: ["CORS_ORIGINS"],
            message: "A wildcard CORS origin is not permitted in production"
          });
        }
        if (!env2.REDIS_REQUIRED) {
          ctx.addIssue({
            code: "custom",
            path: ["REDIS_REQUIRED"],
            message: "Redis is required in production: sessions, rate limiting and revocation depend on it"
          });
        }
        if (!env2.COOKIE_SECURE) {
          ctx.addIssue({
            code: "custom",
            path: ["COOKIE_SECURE"],
            message: "Secure cookies are mandatory in production"
          });
        }
      }
      if (env2.MONGODB_MIN_POOL_SIZE > env2.MONGODB_MAX_POOL_SIZE) {
        ctx.addIssue({
          code: "custom",
          path: ["MONGODB_MIN_POOL_SIZE"],
          message: "The minimum pool size cannot exceed the maximum"
        });
      }
      if (!env2.REDIS_URL && !env2.REDIS_HOST) {
        ctx.addIssue({
          code: "custom",
          path: ["REDIS_URL"],
          message: "Provide REDIS_URL, or REDIS_HOST with REDIS_PORT"
        });
      }
    });
    ConfigurationError = class extends Error {
      name = "ConfigurationError";
      issues;
      constructor(issues) {
        super(
          `Invalid environment configuration:
${issues.map((issue) => `  \u2022 ${issue.path}: ${issue.message}`).join("\n")}`
        );
        this.issues = issues;
      }
    };
    isProduction = (env2) => env2.NODE_ENV === "production";
    isTest = (env2) => env2.NODE_ENV === "test";
    cookieSecure = (env2) => env2.COOKIE_SECURE ?? isProduction(env2);
  }
});

// src/infra/logger.ts
var logger_exports = {};
__export(logger_exports, {
  REDACTION_PATHS: () => REDACTION_PATHS,
  createLogger: () => createLogger,
  createLoggerOptions: () => createLoggerOptions,
  createSilentLogger: () => createSilentLogger,
  serialiseError: () => serialiseError
});
function createLoggerOptions(env2) {
  const options = {
    level: env2.LOG_LEVEL,
    base: {
      service: env2.SERVICE_NAME,
      env: env2.NODE_ENV,
      instance: env2.INSTANCE_ID ?? `${process.pid}`
    },
    timestamp: pino.stdTimeFunctions.isoTime,
    redact: {
      paths: [...REDACTION_PATHS],
      censor: REDACTED,
      remove: false
    },
    formatters: {
      level: (label) => ({ level: label })
    }
  };
  if (env2.LOG_PRETTY) {
    options.transport = {
      target: "pino-pretty",
      options: {
        colorize: true,
        translateTime: "SYS:HH:MM:ss.l",
        ignore: "pid,hostname,service,env,instance",
        messageFormat: "{service} {msg}"
      }
    };
  }
  return options;
}
function createLogger(env2) {
  return pino(createLoggerOptions(env2));
}
function createSilentLogger() {
  return pino({ level: "silent" });
}
function serialiseError(error) {
  if (error instanceof Error) {
    const code = error.code;
    return {
      err: {
        type: error.name,
        message: error.message,
        stack: error.stack,
        ...typeof code === "string" ? { code } : {}
      }
    };
  }
  return { err: { type: "UnknownError", message: String(error) } };
}
var REDACTED, REDACTION_PATHS;
var init_logger = __esm({
  "src/infra/logger.ts"() {
    REDACTED = "[redacted]";
    REDACTION_PATHS = [
      "req.headers.cookie",
      "req.headers.authorization",
      "req.headers['x-csrf-token']",
      "req.headers['idempotency-key']",
      "res.headers['set-cookie']",
      "password",
      "currentPassword",
      "newPassword",
      "temporaryPassword",
      "passwordHash",
      "password_hash",
      "*.password",
      "*.currentPassword",
      "*.newPassword",
      "*.temporaryPassword",
      "*.passwordHash",
      "*.token",
      "*.accessToken",
      "*.refreshToken",
      "*.csrfToken",
      "*.sessionId",
      "*.sid",
      "*.secret",
      "*.passwordResetToken",
      "*.uri",
      "*.connectionString",
      "*.MONGODB_URI",
      "*.REDIS_URL",
      "*.REDIS_PASSWORD",
      "*.SESSION_SECRET"
    ];
  }
});
function createPasswordHasher(env2) {
  const params = {
    memoryCost: env2.ARGON2_MEMORY_KIB,
    timeCost: env2.ARGON2_TIME_COST,
    parallelism: env2.ARGON2_PARALLELISM
  };
  const options = {
    algorithm: ARGON2ID,
    ...params,
    outputLen: 32
  };
  return {
    async hash(plaintext) {
      return hash(plaintext, options);
    },
    async verify(digest, plaintext) {
      try {
        return await verify(digest, plaintext, options);
      } catch {
        return false;
      }
    },
    needsRehash(digest) {
      const parsed = parseArgon2Params(digest);
      if (!parsed) return true;
      return parsed.memoryCost < params.memoryCost || parsed.timeCost < params.timeCost || parsed.parallelism !== params.parallelism;
    }
  };
}
function parseArgon2Params(digest) {
  const parts = digest.split("$");
  if (parts.length < 4 || parts[1] !== "argon2id") return null;
  const params = /* @__PURE__ */ new Map();
  for (const pair of (parts[3] ?? "").split(",")) {
    const [key, value] = pair.split("=");
    if (key && value !== void 0) params.set(key, Number.parseInt(value, 10));
  }
  const memoryCost = params.get("m");
  const timeCost = params.get("t");
  const parallelism = params.get("p");
  if (memoryCost === void 0 || timeCost === void 0 || parallelism === void 0) return null;
  return { memoryCost, timeCost, parallelism };
}
var ARGON2ID;
var init_password = __esm({
  "src/infra/crypto/password.ts"() {
    ARGON2ID = 2;
  }
});

// src/infra/cache/domains.ts
function mergeInvalidationPlans(...plans) {
  const groups = /* @__PURE__ */ new Set();
  const domains = /* @__PURE__ */ new Map();
  for (const plan of plans) {
    if (!plan) continue;
    for (const group of plan.groups ?? []) groups.add(group);
    for (const entry of plan.domains ?? []) domains.set(`${entry.group}::${entry.domain}`, entry);
  }
  return { groups: [...groups], domains: [...domains.values()] };
}
var CACHE_GROUPS, attendanceDomains, assessmentDomains, dashboardDomains, userDomains, notificationDomains, structureDomains;
var init_domains = __esm({
  "src/infra/cache/domains.ts"() {
    CACHE_GROUPS = {
      academicStructure: "structure",
      attendance: "attendance",
      assessments: "assessments",
      announcements: "announcements",
      notifications: "notifications",
      dashboards: "dashboards",
      reports: "reports",
      settings: "settings",
      users: "users"
    };
    attendanceDomains = {
      summaryForStudent: (studentId) => `summary:student:${studentId}`,
      historyForStudent: (studentId) => `history:student:${studentId}`,
      sessionsForOffering: (offeringId) => `sessions:offering:${offeringId}`,
      reportForOffering: (offeringId) => `report:offering:${offeringId}`,
      shortageScan: (scopeKey) => `shortage:${scopeKey}`
    };
    assessmentDomains = {
      studentView: (studentId) => `student:${studentId}`,
      gridForAssessment: (assessmentId) => `grid:${assessmentId}`,
      listForOffering: (offeringId) => `list:offering:${offeringId}`,
      reportForOffering: (offeringId) => `report:offering:${offeringId}`
    };
    dashboardDomains = {
      student: (userId) => `student:${userId}`,
      faculty: (userId) => `faculty:${userId}`,
      administrator: "administrator"
    };
    userDomains = {
      session: (userId) => `session:${userId}`,
      permissions: (userId) => `permissions:${userId}`,
      roster: (offeringId) => `roster:${offeringId}`
    };
    notificationDomains = {
      unreadForUser: (userId) => `unread:${userId}`
    };
    structureDomains = {
      tree: "tree",
      departments: "departments",
      programmes: "programmes",
      terms: "terms"
    };
  }
});

// src/infra/cache/cache.ts
var VERSION_FALLBACK, CacheService;
var init_cache = __esm({
  "src/infra/cache/cache.ts"() {
    init_domains();
    VERSION_FALLBACK = "0";
    CacheService = class {
      store;
      prefix;
      enabled;
      jitterRatio;
      logger;
      random;
      counters = {
        hits: 0,
        misses: 0,
        sets: 0,
        invalidations: 0,
        errors: 0,
        degradedReads: 0,
        revalidationsFailed: 0,
        loaderInFlightCollapsed: 0
      };
      inFlight = /* @__PURE__ */ new Map();
      constructor(options) {
        this.store = options.store;
        this.prefix = options.prefix;
        this.enabled = options.enabled;
        this.jitterRatio = options.ttlJitterRatio;
        this.logger = options.logger;
        this.random = options.random ?? Math.random;
      }
      get isEnabled() {
        return this.enabled && this.store.available;
      }
      stats() {
        return { ...this.counters };
      }
      resetStats() {
        for (const key of Object.keys(this.counters)) {
          this.counters[key] = 0;
        }
      }
      tag(group) {
        return `{${this.prefix}:c:${group}}`;
      }
      groupVersionKey(group) {
        return `${this.tag(group)}:gen`;
      }
      domainVersionKey(group, domain) {
        return `${this.tag(group)}:dv:${encodeURIComponent(domain)}`;
      }
      valueKey(key, groupVersion, domainVersion) {
        const parts = (key.parts ?? []).filter((part) => part !== void 0 && part !== null).map((part) => encodeURIComponent(String(part))).join(":");
        const suffix = parts.length > 0 ? `:${parts}` : "";
        return `${this.tag(key.group)}:g${groupVersion}:d${encodeURIComponent(key.domain)}:v${domainVersion}${suffix}`;
      }
      ttlWithJitter(ttlSeconds) {
        if (this.jitterRatio <= 0) return ttlSeconds;
        const spread = ttlSeconds * this.jitterRatio;
        const offset = (this.random() * 2 - 1) * spread;
        return Math.max(1, Math.round(ttlSeconds + offset));
      }
      async readVersions(key) {
        const [groupVersion, domainVersion] = await this.store.mget([
          this.groupVersionKey(key.group),
          this.domainVersionKey(key.group, key.domain)
        ]);
        return {
          groupVersion: groupVersion ?? VERSION_FALLBACK,
          domainVersion: domainVersion ?? VERSION_FALLBACK
        };
      }
      async get(key) {
        if (!this.enabled || !this.store.available) return null;
        try {
          const { groupVersion, domainVersion } = await this.readVersions(key);
          return await this.store.get(this.valueKey(key, groupVersion, domainVersion));
        } catch (error) {
          this.counters.errors += 1;
          this.logger.warn({ err: error, group: key.group, domain: key.domain }, "cache marker read failed");
          return null;
        }
      }
      async set(key, value, ttlSeconds) {
        if (!this.enabled || !this.store.available) return;
        try {
          const { groupVersion, domainVersion } = await this.readVersions(key);
          await this.store.set(this.valueKey(key, groupVersion, domainVersion), value, ttlSeconds);
        } catch (error) {
          this.counters.errors += 1;
          this.logger.warn({ err: error, group: key.group, domain: key.domain }, "cache marker write failed");
        }
      }
      async getOrLoad(key, options) {
        if (options.skip || !this.enabled) {
          return { value: await options.load(), source: "origin", degraded: false };
        }
        if (!this.store.available) {
          this.counters.degradedReads += 1;
          this.logger.debug({ group: key.group, domain: key.domain }, "cache unavailable; reading origin");
          return { value: await options.load(), source: "origin", degraded: true };
        }
        let logicalKey;
        try {
          const { groupVersion, domainVersion } = await this.readVersions(key);
          logicalKey = this.valueKey(key, groupVersion, domainVersion);
          const raw = await this.store.get(logicalKey);
          if (raw !== null) {
            const parsed = JSON.parse(raw);
            if (!options.revalidate || await options.revalidate(parsed)) {
              this.counters.hits += 1;
              return { value: parsed, source: "cache", degraded: false };
            }
            this.counters.revalidationsFailed += 1;
            this.logger.debug(
              { group: key.group, domain: key.domain },
              "cached value failed revalidation; reloading"
            );
          }
          this.counters.misses += 1;
        } catch (error) {
          this.counters.errors += 1;
          this.logger.warn(
            { err: error, group: key.group, domain: key.domain },
            "cache read failed; falling back to origin"
          );
          return { value: await options.load(), source: "origin", degraded: true };
        }
        const existing = this.inFlight.get(logicalKey);
        if (existing) {
          this.counters.loaderInFlightCollapsed += 1;
          return { value: await existing, source: "origin", degraded: false };
        }
        const pending = options.load();
        this.inFlight.set(logicalKey, pending);
        try {
          const value = await pending;
          const mayCache = options.cacheable ? options.cacheable(value) : true;
          if (mayCache) {
            const ttl = this.ttlWithJitter(options.ttlSeconds);
            await this.store.set(logicalKey, JSON.stringify(value), ttl);
            this.counters.sets += 1;
          }
          return { value, source: "origin", degraded: false };
        } catch (error) {
          this.counters.errors += 1;
          this.logger.warn({ err: error, group: key.group }, "cache write failed");
          throw error;
        } finally {
          this.inFlight.delete(logicalKey);
        }
      }
      async drop(key) {
        if (!this.enabled || !this.store.available) return;
        try {
          const { groupVersion, domainVersion } = await this.readVersions(key);
          await this.store.del([this.valueKey(key, groupVersion, domainVersion)]);
        } catch (error) {
          this.counters.errors += 1;
          this.logger.warn({ err: error }, "cache drop failed");
        }
      }
      async invalidate(plan) {
        if (!this.enabled) return;
        const merged = mergeInvalidationPlans(plan);
        const keys = [
          ...(merged.groups ?? []).map((group) => this.groupVersionKey(group)),
          ...(merged.domains ?? []).map((entry) => this.domainVersionKey(entry.group, entry.domain))
        ];
        if (keys.length === 0) return;
        if (!this.store.available) {
          this.logger.warn(
            { count: keys.length },
            "cache invalidation skipped: Redis is unavailable; entries will expire by TTL"
          );
          return;
        }
        let applied = 0;
        for (const key of keys) {
          try {
            await this.store.incr(key);
            applied += 1;
          } catch (error) {
            this.counters.errors += 1;
            this.logger.error({ err: error, key }, "cache invalidation failed for key");
          }
        }
        this.counters.invalidations += applied;
      }
      async purgeAll(maxKeys = 1e4) {
        if (!this.enabled || !this.store.available) return 0;
        const removed = await this.store.deleteByPrefix(`${this.prefix}:c:`, maxKeys);
        this.counters.invalidations += removed;
        return removed;
      }
      keyPreview(key) {
        return `${this.tag(key.group)}:g*:d${encodeURIComponent(key.domain)}:v*`;
      }
    };
  }
});

// src/infra/cache/memory-store.ts
var MemoryStore;
var init_memory_store = __esm({
  "src/infra/cache/memory-store.ts"() {
    MemoryStore = class {
      kind = "memory";
      available = true;
      entries = /* @__PURE__ */ new Map();
      sweepTimer;
      now;
      constructor(options = {}) {
        this.now = options.now ?? (() => Date.now());
        const interval = options.sweepIntervalMs ?? 6e4;
        if (interval > 0) {
          this.sweepTimer = setInterval(() => this.sweep(), interval);
          this.sweepTimer.unref?.();
        }
      }
      sweep() {
        const current = this.now();
        for (const [key, entry] of this.entries) {
          if (entry.expiresAt !== null && entry.expiresAt <= current) {
            this.entries.delete(key);
          }
        }
      }
      size() {
        return this.entries.size;
      }
      dispose() {
        if (this.sweepTimer) clearInterval(this.sweepTimer);
        this.entries.clear();
      }
      read(key) {
        const entry = this.entries.get(key);
        if (!entry) return null;
        if (entry.expiresAt !== null && entry.expiresAt <= this.now()) {
          this.entries.delete(key);
          return null;
        }
        return entry;
      }
      async get(key) {
        return this.read(key)?.value ?? null;
      }
      async set(key, value, ttlSeconds) {
        this.entries.set(key, {
          value,
          expiresAt: ttlSeconds === void 0 ? null : this.now() + ttlSeconds * 1e3
        });
      }
      async del(keys) {
        let removed = 0;
        for (const key of keys) {
          if (this.entries.delete(key)) removed += 1;
        }
        return removed;
      }
      async mget(keys) {
        return keys.map((key) => this.read(key)?.value ?? null);
      }
      async incr(key) {
        const entry = this.read(key);
        const current = entry ? Number.parseInt(entry.value, 10) : 0;
        const next = (Number.isFinite(current) ? current : 0) + 1;
        this.entries.set(key, { value: String(next), expiresAt: entry?.expiresAt ?? null });
        return next;
      }
      async expire(key, ttlSeconds) {
        const entry = this.read(key);
        if (!entry) return;
        entry.expiresAt = this.now() + ttlSeconds * 1e3;
      }
      async ttl(key) {
        const entry = this.read(key);
        if (!entry) return -2;
        if (entry.expiresAt === null) return -1;
        return Math.max(0, Math.ceil((entry.expiresAt - this.now()) / 1e3));
      }
      async setIfAbsent(key, value, ttlSeconds) {
        if (this.read(key)) return false;
        await this.set(key, value, ttlSeconds);
        return true;
      }
      async getAndDelete(key) {
        const entry = this.read(key);
        if (!entry) return null;
        this.entries.delete(key);
        return entry.value;
      }
      async deleteByPrefix(prefix, maxKeys = 1e4) {
        let deleted = 0;
        for (const key of this.entries.keys()) {
          if (deleted >= maxKeys) break;
          if (key.startsWith(prefix)) {
            this.entries.delete(key);
            deleted += 1;
          }
        }
        return deleted;
      }
      async ping() {
        return true;
      }
    };
  }
});
function redactRedisUrl(url) {
  return url.replace(/\/\/[^@/]*@/, "//***:***@");
}
async function connectRedis(options) {
  const { env: env2, logger: logger2 } = options;
  const url = options.url ?? resolveRedisUrl(env2);
  const client = createClient({
    url,
    disableOfflineQueue: true,
    commandsQueueMaxLength: 1e3,
    socket: {
      connectTimeout: env2.REDIS_CONNECT_TIMEOUT_MS,
      keepAlive: true,
      /**
       * Reconnection is unbounded, with the delay capped.
       *
       * ## Why giving up is the wrong behaviour here
       *
       * An earlier version returned an `Error` once `REDIS_MAX_RECONNECT_ATTEMPTS` was
       * exceeded. In the `redis` client, returning an error from this strategy **terminates
       * reconnection for the lifetime of the process** — so a Redis instance that went away
       * for a few minutes left the API permanently unable to create sessions. Sign-in kept
       * failing with `DEPENDENCY_UNAVAILABLE` until somebody restarted the service, even
       * though Redis had been healthy again for hours.
       *
       * That is the worst possible failure shape: a transient outage becomes a permanent one,
       * and the symptom (login broken) points nowhere near the cause (a client that stopped
       * trying). Managed Redis instances are routinely recycled, so this is not an edge case.
       *
       * Retrying forever with a capped delay is the correct policy for a session store: the
       * cost of retrying while Redis is down is one connection attempt every 30 seconds, and
       * the benefit is that recovery is automatic. `connected` is read from `client.isReady`,
       * so every caller sees the real current state rather than a latched flag.
       */
      reconnectStrategy: (retries) => {
        const base = Math.min(2 ** retries * 50, 3e4);
        const delay = base + Math.floor(Math.random() * 250);
        if (retries <= env2.REDIS_MAX_RECONNECT_ATTEMPTS) {
          logger2.warn({ attempt: retries, delayMs: delay }, "redis reconnect scheduled");
        } else if (retries % 20 === 0) {
          logger2.error(
            { attempts: retries, delayMs: delay },
            "redis still unreachable; sessions and cache remain unavailable, still retrying"
          );
        }
        return delay;
      }
    }
  });
  client.on("error", (error) => {
    logger2.warn({ err: error }, "redis client error");
  });
  client.on("ready", () => logger2.info("redis ready"));
  client.on("end", () => logger2.warn("redis connection closed"));
  await client.connect();
  const context = {
    client,
    url: redactRedisUrl(url),
    get connected() {
      return client.isReady;
    },
    async ping() {
      try {
        await client.ping();
        return true;
      } catch {
        return false;
      }
    },
    async close() {
      try {
        await client.quit();
      } catch {
        client.destroy();
      }
    }
  };
  return context;
}
async function withTimeout(operation, ms, label) {
  let timer;
  try {
    return await Promise.race([
      operation,
      new Promise((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
      })
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}
var init_client = __esm({
  "src/infra/redis/client.ts"() {
    init_env();
  }
});

// src/infra/cache/redis-store.ts
var RedisStore;
var init_redis_store = __esm({
  "src/infra/cache/redis-store.ts"() {
    init_client();
    RedisStore = class {
      constructor(client, commandTimeoutMs) {
        this.client = client;
        this.commandTimeoutMs = commandTimeoutMs;
        this.availableFlag = client.isReady;
        client.on("ready", () => {
          this.availableFlag = true;
        });
        client.on("end", () => {
          this.availableFlag = false;
        });
        client.on("error", () => {
          this.availableFlag = false;
        });
      }
      client;
      commandTimeoutMs;
      kind = "redis";
      availableFlag = false;
      get available() {
        return this.availableFlag && this.client.isReady;
      }
      async run(label, operation) {
        const result = await withTimeout(operation(), this.commandTimeoutMs, `redis ${label}`);
        this.availableFlag = true;
        return result;
      }
      async get(key) {
        return this.run("get", () => this.client.get(key));
      }
      async set(key, value, ttlSeconds) {
        if (ttlSeconds === void 0) {
          await this.run("set", () => this.client.set(key, value));
          return;
        }
        const ttlMs = Math.max(1, Math.ceil(ttlSeconds * 1e3));
        await this.run("set-ex", () => this.client.set(key, value, { PX: ttlMs }));
      }
      async del(keys) {
        if (keys.length === 0) return 0;
        return this.run("del", () => this.client.del([...keys]));
      }
      async mget(keys) {
        if (keys.length === 0) return [];
        const values = await this.run("mget", () => this.client.mGet([...keys]));
        return values.map((value) => value === null || value === void 0 ? null : String(value));
      }
      async incr(key) {
        return this.run("incr", () => this.client.incr(key));
      }
      async expire(key, ttlSeconds) {
        await this.run(
          "expire",
          () => this.client.expire(key, Math.max(1, Math.ceil(ttlSeconds)))
        );
      }
      async ttl(key) {
        return this.run("ttl", () => this.client.ttl(key));
      }
      async setIfAbsent(key, value, ttlSeconds) {
        const result = await this.run(
          "set-nx",
          () => this.client.set(key, value, { NX: true, PX: Math.max(1, Math.ceil(ttlSeconds * 1e3)) })
        );
        return result === "OK";
      }
      async getAndDelete(key) {
        const value = await this.run("getdel", () => this.client.getDel(key));
        return value === null ? null : String(value);
      }
      async deleteByPrefix(prefix, maxKeys = 1e4) {
        let cursor = "0";
        let deleted = 0;
        do {
          const reply = await this.run(
            "scan",
            () => this.client.scan(cursor, { MATCH: `${prefix}*`, COUNT: 250 })
          );
          cursor = String(reply.cursor);
          const keys = reply.keys;
          if (keys.length > 0) {
            const budget = keys.slice(0, Math.max(0, maxKeys - deleted));
            if (budget.length > 0) {
              deleted += await this.run("del", () => this.client.del(budget));
            }
            if (deleted >= maxKeys) return deleted;
          }
        } while (cursor !== "0");
        return deleted;
      }
      async ping() {
        try {
          await this.run("ping", () => this.client.ping());
          return true;
        } catch {
          this.availableFlag = false;
          return false;
        }
      }
    };
  }
});
function createMetrics(options) {
  const registry = new Registry();
  registry.setDefaultLabels({ service: options.serviceName });
  if (options.collectDefaults !== false) {
    collectDefaultMetrics({ register: registry, prefix: "ams_" });
  }
  const httpRequests = new Counter({
    name: "ams_http_requests_total",
    help: "Total HTTP requests handled, labelled by method, matched route and status class.",
    labelNames: ["method", "route", "status"],
    registers: [registry]
  });
  const httpDuration = new Histogram({
    name: "ams_http_request_duration_seconds",
    help: "HTTP request latency in seconds.",
    labelNames: ["method", "route", "status"],
    buckets: [0.01, 0.025, 0.05, 0.08, 0.15, 0.3, 0.5, 1, 2, 5],
    registers: [registry]
  });
  const cacheHits = new Gauge({
    name: "ams_cache_hits_total",
    help: "Cumulative cache hits since process start.",
    registers: [registry]
  });
  const cacheMisses = new Gauge({
    name: "ams_cache_misses_total",
    help: "Cumulative cache misses since process start.",
    registers: [registry]
  });
  const cacheErrors = new Gauge({
    name: "ams_cache_errors_total",
    help: "Cumulative cache operation failures since process start.",
    registers: [registry]
  });
  const cacheDegraded = new Gauge({
    name: "ams_cache_degraded_reads_total",
    help: "Reads served directly from MongoDB because Redis was unavailable.",
    registers: [registry]
  });
  const mongoUp = new Gauge({
    name: "ams_mongo_up",
    help: "1 when the MongoDB ping succeeded during the last health probe.",
    registers: [registry]
  });
  const redisUp = new Gauge({
    name: "ams_redis_up",
    help: "1 when the Redis ping succeeded during the last health probe.",
    registers: [registry]
  });
  const rateLimitDegraded = new Gauge({
    name: "ams_rate_limit_degraded_total",
    help: "Requests limited per-instance because the distributed limiter was unavailable.",
    registers: [registry]
  });
  const jobsProcessed = new Counter({
    name: "ams_jobs_processed_total",
    help: "Background jobs finished, labelled by type and outcome.",
    labelNames: ["type", "status"],
    registers: [registry]
  });
  const jobQueueDepth = new Gauge({
    name: "ams_job_queue_depth",
    help: "Number of background jobs by state.",
    labelNames: ["state"],
    registers: [registry]
  });
  const readinessGauge = new Gauge({
    name: "ams_ready",
    help: "1 when every required dependency is reachable.",
    registers: [registry]
  });
  return {
    registry,
    observeHttpRequest({ method, route, status, durationSeconds }) {
      const statusLabel = String(status);
      httpRequests.inc({ method, route, status: statusLabel });
      httpDuration.observe({ method, route, status: statusLabel }, durationSeconds);
    },
    recordCacheStats(stats) {
      cacheHits.set(stats.hits);
      cacheMisses.set(stats.misses);
      cacheErrors.set(stats.errors);
      cacheDegraded.set(stats.degradedReads);
    },
    setMongoUp(up) {
      mongoUp.set(up ? 1 : 0);
      readinessGauge.set(up ? 1 : 0);
    },
    setRedisUp(up) {
      redisUp.set(up ? 1 : 0);
    },
    setRateLimitDegraded(total) {
      rateLimitDegraded.set(total);
    },
    recordJobProcessed({ type, status }) {
      jobsProcessed.inc({ type, status });
    },
    setJobQueueDepth(state) {
      jobQueueDepth.set({ state: "queued" }, state.queued);
      jobQueueDepth.set({ state: "running" }, state.running);
      jobQueueDepth.set({ state: "failed" }, state.failed);
    },
    contentType() {
      return registry.contentType;
    },
    render() {
      return registry.metrics();
    },
    reset() {
      registry.resetMetrics();
    }
  };
}
var init_metrics = __esm({
  "src/infra/metrics.ts"() {
  }
});
function buildMongooseOptions(env2, dbName) {
  return {
    dbName,
    maxPoolSize: env2.MONGODB_MAX_POOL_SIZE,
    minPoolSize: env2.MONGODB_MIN_POOL_SIZE,
    serverSelectionTimeoutMS: env2.MONGODB_SERVER_SELECTION_TIMEOUT_MS,
    connectTimeoutMS: env2.MONGODB_CONNECT_TIMEOUT_MS,
    socketTimeoutMS: env2.MONGODB_SOCKET_TIMEOUT_MS,
    bufferCommands: false,
    autoIndex: env2.NODE_ENV !== "production",
    readPreference: "primary",
    retryWrites: true,
    appName: `${env2.SERVICE_NAME}`
  };
}
async function connectMongo(options) {
  const { env: env2, logger: logger2 } = options;
  const uri = options.uri ?? env2.MONGODB_URI;
  const dbName = options.dbName ?? env2.MONGODB_DB_NAME;
  mongoose.set("strictQuery", true);
  mongoose.set("runValidators", true);
  mongoose.connection.on("connected", () => logger2.info({ dbName }, "mongodb connected"));
  mongoose.connection.on("disconnected", () => logger2.warn("mongodb disconnected"));
  mongoose.connection.on("reconnected", () => logger2.info("mongodb reconnected"));
  mongoose.connection.on("error", (error) => {
    logger2.error({ err: error }, "mongodb connection error");
  });
  await mongoose.connect(uri, buildMongooseOptions(env2, dbName));
  const connection = mongoose.connection;
  let supportsTransactions = false;
  try {
    const hello = await connection.db?.admin().command({ hello: 1 });
    supportsTransactions = Boolean(hello?.setName) || hello?.msg === "isdbgrid";
  } catch (error) {
    logger2.warn({ err: error }, "could not determine transaction support; assuming unavailable");
  }
  if (env2.MONGODB_TRANSACTIONS && !supportsTransactions) {
    logger2.warn(
      "MONGODB_TRANSACTIONS is enabled but the deployment is a standalone server; multi-document writes will fall back to ordered, best-effort rollback"
    );
  }
  const context = {
    connection,
    uri: redactUri(uri),
    dbName,
    supportsTransactions: supportsTransactions && env2.MONGODB_TRANSACTIONS,
    async ping() {
      try {
        await connection.db?.admin().command({ ping: 1 });
        return true;
      } catch {
        return false;
      }
    },
    async close() {
      await mongoose.connection.close(false);
    }
  };
  return context;
}
function redactUri(uri) {
  return uri.replace(/\/\/[^@/]+@/, "//***:***@");
}
async function withTransaction(context, work, options = {}) {
  if (!context.supportsTransactions) {
    options.logger?.warn(
      { label: options.label },
      "running without a transaction: deployment does not support multi-document atomicity"
    );
    return work(null);
  }
  const session = await mongoose.startSession();
  try {
    let result;
    await session.withTransaction(
      async () => {
        result = await work(session);
      },
      {
        readConcern: { level: "snapshot" },
        writeConcern: { w: "majority" },
        maxCommitTimeMS: 15e3
      }
    );
    return result;
  } finally {
    await session.endSession();
  }
}
var init_mongo = __esm({
  "src/infra/mongo.ts"() {
  }
});
function generateOpaqueToken(bytes = 32) {
  return randomBytes(bytes).toString("base64url");
}
function sha256Hex(value) {
  return createHash("sha256").update(value).digest("hex");
}
function hmacSha256Hex(secret, value) {
  return createHmac("sha256", secret).update(value).digest("hex");
}
function timingSafeEqualString(a, b) {
  const bufferA = Buffer.from(a, "utf8");
  const bufferB = Buffer.from(b, "utf8");
  if (bufferA.length !== bufferB.length) return false;
  return timingSafeEqual(bufferA, bufferB);
}
function generateTemporaryPassword(length = 14) {
  const required = [
    pick(UNAMBIGUOUS_ALPHABET.slice(0, 24)),
    pick(UNAMBIGUOUS_ALPHABET.slice(24, 49)),
    pick("23456789"),
    pick(SYMBOLS)
  ];
  const remaining = Array.from(
    { length: Math.max(required.length, length - required.length) },
    () => pick(UNAMBIGUOUS_ALPHABET + SYMBOLS)
  );
  return shuffle([...required, ...remaining]).join("");
}
function pick(alphabet) {
  return alphabet[randomInt(0, alphabet.length)];
}
function shuffle(items) {
  for (let i = items.length - 1; i > 0; i -= 1) {
    const j = randomInt(0, i + 1);
    const swap = items[i];
    items[i] = items[j];
    items[j] = swap;
  }
  return items;
}
function deriveCsrfToken(sessionSecret, sessionId) {
  return hmacSha256Hex(sessionSecret, `csrf:${sessionId}`);
}
var UNAMBIGUOUS_ALPHABET, SYMBOLS;
var init_tokens = __esm({
  "src/infra/crypto/tokens.ts"() {
    UNAMBIGUOUS_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    SYMBOLS = "!@#$%^&*";
  }
});

// ../../packages/contracts/dist/index.js
var dist_exports = {};
__export(dist_exports, {
  ACCOUNT_STATUSES: () => ACCOUNT_STATUSES,
  ACCOUNT_STATUS_LABELS: () => ACCOUNT_STATUS_LABELS,
  ANNOUNCEMENT_AUDIENCES: () => ANNOUNCEMENT_AUDIENCES,
  ANNOUNCEMENT_PRIORITIES: () => ANNOUNCEMENT_PRIORITIES,
  ANNOUNCEMENT_SCOPE_TYPES: () => ANNOUNCEMENT_SCOPE_TYPES,
  ANNOUNCEMENT_STATES: () => ANNOUNCEMENT_STATES,
  API_ERROR_CODES: () => API_ERROR_CODES,
  API_ERROR_STATUS: () => API_ERROR_STATUS,
  ASSESSMENT_SORT_FIELDS: () => ASSESSMENT_SORT_FIELDS,
  ASSESSMENT_STATES: () => ASSESSMENT_STATES,
  ASSESSMENT_STATE_LABELS: () => ASSESSMENT_STATE_LABELS,
  ASSESSMENT_TYPES: () => ASSESSMENT_TYPES,
  ASSESSMENT_TYPE_LABELS: () => ASSESSMENT_TYPE_LABELS,
  ASSESSMENT_TYPE_SHORT_LABELS: () => ASSESSMENT_TYPE_SHORT_LABELS,
  ATTENDANCE_STATUSES: () => ATTENDANCE_STATUSES,
  ATTENDANCE_STATUS_LABELS: () => ATTENDANCE_STATUS_LABELS,
  AUDIT_ACTIONS: () => AUDIT_ACTIONS,
  AUDIT_ACTION_LABELS: () => AUDIT_ACTION_LABELS,
  BROADCAST_AUDIENCES: () => BROADCAST_AUDIENCES,
  BROWSER_SAFE_HEADERS: () => BROWSER_SAFE_HEADERS,
  CORRECTION_RESOURCE_TYPES: () => CORRECTION_RESOURCE_TYPES,
  CORRECTION_STATUSES: () => CORRECTION_STATUSES,
  CORRECTION_STATUS_LABELS: () => CORRECTION_STATUS_LABELS,
  COURSE_SORT_FIELDS: () => COURSE_SORT_FIELDS,
  COURSE_TYPES: () => COURSE_TYPES,
  CSRF_COOKIE: () => CSRF_COOKIE,
  CSRF_HEADER: () => CSRF_HEADER,
  DAY_OF_WEEK_LABELS: () => DAY_OF_WEEK_LABELS,
  DEFAULT_ASSESSMENT_SCHEME: () => DEFAULT_ASSESSMENT_SCHEME,
  DEFAULT_ATTENDANCE_POLICY: () => DEFAULT_ATTENDANCE_POLICY,
  DEFAULT_PAGE_SIZE: () => DEFAULT_PAGE_SIZE,
  DEFAULT_ROLE_PERMISSIONS: () => DEFAULT_ROLE_PERMISSIONS,
  DEFAULT_SESSION_SECURITY: () => DEFAULT_SESSION_SECURITY,
  ENROLMENT_STATUSES: () => ENROLMENT_STATUSES,
  EXPORT_DATASETS: () => EXPORT_DATASETS,
  FACULTY_ASSIGNMENT_ROLES: () => FACULTY_ASSIGNMENT_ROLES,
  FACULTY_ASSIGNMENT_ROLE_LABELS: () => FACULTY_ASSIGNMENT_ROLE_LABELS,
  FACULTY_SORT_FIELDS: () => FACULTY_SORT_FIELDS,
  IDEMPOTENCY_HEADER: () => IDEMPOTENCY_HEADER,
  IMPORT_COLUMN_SPECS: () => IMPORT_COLUMN_SPECS,
  IMPORT_KINDS: () => IMPORT_KINDS,
  IMPORT_REQUIRED_COLUMNS: () => IMPORT_REQUIRED_COLUMNS,
  INLINE_EXPORT_ROW_LIMIT: () => INLINE_EXPORT_ROW_LIMIT,
  JOB_STATUSES: () => JOB_STATUSES,
  JOB_TYPES: () => JOB_TYPES,
  MAX_IMPORT_FILE_BYTES: () => MAX_IMPORT_FILE_BYTES,
  MAX_IMPORT_ROWS: () => MAX_IMPORT_ROWS,
  MAX_PAGE_SIZE: () => MAX_PAGE_SIZE,
  MONITORING_STATUS_VALUES: () => MONITORING_STATUS_VALUES,
  NOTIFICATION_PRIORITIES: () => NOTIFICATION_PRIORITIES,
  NOTIFICATION_TYPES: () => NOTIFICATION_TYPES,
  OFFERING_SORT_FIELDS: () => OFFERING_SORT_FIELDS,
  PASSWORD_MAX_LENGTH: () => PASSWORD_MAX_LENGTH,
  PASSWORD_MIN_LENGTH: () => PASSWORD_MIN_LENGTH,
  PERMISSIONS: () => PERMISSIONS,
  PERMISSION_CATALOGUE: () => PERMISSION_CATALOGUE,
  PERMISSION_GROUPS: () => PERMISSION_GROUPS,
  POLICY_SCOPES: () => POLICY_SCOPES,
  RECORD_STATUSES: () => RECORD_STATUSES,
  REMINDER_STAGES: () => REMINDER_STAGES,
  REQUEST_ID_HEADER: () => REQUEST_ID_HEADER,
  RESULT_STATUSES: () => RESULT_STATUSES,
  RESULT_STATUS_LABELS: () => RESULT_STATUS_LABELS,
  SESSION_COOKIE: () => SESSION_COOKIE,
  SESSION_STATUSES: () => SESSION_STATUSES,
  SESSION_SUBMISSION_STATES: () => SESSION_SUBMISSION_STATES,
  SORT_DIRECTIONS: () => SORT_DIRECTIONS,
  STUDENT_SORT_FIELDS: () => STUDENT_SORT_FIELDS,
  USER_ROLES: () => USER_ROLES,
  academicCalendarEntrySchema: () => academicCalendarEntrySchema,
  academicStructureTreeSchema: () => academicStructureTreeSchema,
  academicTermDtoSchema: () => academicTermDtoSchema,
  academicYearDtoSchema: () => academicYearDtoSchema,
  accountDtoSchema: () => accountDtoSchema,
  accountStatusSchema: () => accountStatusSchema,
  adminDashboardSchema: () => adminDashboardSchema,
  announcementAudienceSchema: () => announcementAudienceSchema,
  announcementDtoSchema: () => announcementDtoSchema,
  announcementPrioritySchema: () => announcementPrioritySchema,
  announcementScopeTypeSchema: () => announcementScopeTypeSchema,
  announcementStateSchema: () => announcementStateSchema,
  apiErrorResponseSchema: () => apiErrorResponseSchema,
  apiErrorSchema: () => apiErrorSchema,
  apiFieldIssueSchema: () => apiFieldIssueSchema,
  assessmentComponentSchema: () => assessmentComponentSchema,
  assessmentDefinitionDtoSchema: () => assessmentDefinitionDtoSchema,
  assessmentResultDtoSchema: () => assessmentResultDtoSchema,
  assessmentResultsSummarySchema: () => assessmentResultsSummarySchema,
  assessmentRevisionDtoSchema: () => assessmentRevisionDtoSchema,
  assessmentSchemeRecordSchema: () => assessmentSchemeRecordSchema,
  assessmentSchemeSchema: () => assessmentSchemeSchema,
  assessmentStateSchema: () => assessmentStateSchema,
  assessmentTypeSchema: () => assessmentTypeSchema,
  attendanceCountsSchema: () => attendanceCountsSchema,
  attendanceDistributionEntrySchema: () => attendanceDistributionEntrySchema,
  attendanceDistributionSchema: () => attendanceDistributionSchema,
  attendanceHistoryEntrySchema: () => attendanceHistoryEntrySchema,
  attendanceHistoryQuerySchema: () => attendanceHistoryQuerySchema,
  attendancePolicyRecordSchema: () => attendancePolicyRecordSchema,
  attendancePolicySchema: () => attendancePolicySchema,
  attendanceRecordDtoSchema: () => attendanceRecordDtoSchema,
  attendanceRecoverySchema: () => attendanceRecoverySchema,
  attendanceReminderPatchSchema: () => attendanceReminderPatchSchema,
  attendanceReminderSettingsSchema: () => attendanceReminderSettingsSchema,
  attendanceSessionDetailSchema: () => attendanceSessionDetailSchema,
  attendanceSessionDtoSchema: () => attendanceSessionDtoSchema,
  attendanceSessionHistoryEntrySchema: () => attendanceSessionHistoryEntrySchema,
  attendanceShortageReportSchema: () => attendanceShortageReportSchema,
  attendanceStandingSchema: () => attendanceStandingSchema,
  attendanceStatusSchema: () => attendanceStatusSchema,
  attendanceSummarySchema: () => attendanceSummarySchema,
  auditActionSchema: () => auditActionSchema,
  auditChangeSchema: () => auditChangeSchema,
  auditLogDtoSchema: () => auditLogDtoSchema,
  authSessionDtoSchema: () => authSessionDtoSchema,
  batchDtoSchema: () => batchDtoSchema,
  booleanQueryParamSchema: () => booleanQueryParamSchema,
  broadcastAudienceSchema: () => broadcastAudienceSchema,
  broadcastNotificationRequestSchema: () => broadcastNotificationRequestSchema,
  broadcastNotificationResponseSchema: () => broadcastNotificationResponseSchema,
  broadcastPreviewSchema: () => broadcastPreviewSchema,
  broadcastTargetSchema: () => broadcastTargetSchema,
  buildPaginationMeta: () => buildPaginationMeta,
  calendarDateSchema: () => calendarDateSchema,
  cancelAttendanceSessionRequestSchema: () => cancelAttendanceSessionRequestSchema,
  cancelClassRequestSchema: () => cancelClassRequestSchema,
  changeEmailRequestSchema: () => changeEmailRequestSchema,
  changePasswordRequestSchema: () => changePasswordRequestSchema,
  clockTimeSchema: () => clockTimeSchema,
  computePercentage: () => computePercentage,
  correctAssessmentResultRequestSchema: () => correctAssessmentResultRequestSchema,
  correctAttendanceRecordRequestSchema: () => correctAttendanceRecordRequestSchema,
  correctionProposedValueSchema: () => correctionProposedValueSchema,
  correctionRequestDtoSchema: () => correctionRequestDtoSchema,
  correctionResourceTypeSchema: () => correctionResourceTypeSchema,
  correctionStatusSchema: () => correctionStatusSchema,
  courseAssessmentReportSchema: () => courseAssessmentReportSchema,
  courseAttendanceReportSchema: () => courseAttendanceReportSchema,
  courseDtoSchema: () => courseDtoSchema,
  courseOfferingDtoSchema: () => courseOfferingDtoSchema,
  courseTypeSchema: () => courseTypeSchema,
  createAcademicTermRequestSchema: () => createAcademicTermRequestSchema,
  createAcademicYearRequestSchema: () => createAcademicYearRequestSchema,
  createAnnouncementRequestSchema: () => createAnnouncementRequestSchema,
  createAssessmentRequestSchema: () => createAssessmentRequestSchema,
  createAttendanceSessionRequestSchema: () => createAttendanceSessionRequestSchema,
  createBatchRequestSchema: () => createBatchRequestSchema,
  createCorrectionRequestSchema: () => createCorrectionRequestSchema,
  createCourseOfferingRequestSchema: () => createCourseOfferingRequestSchema,
  createCourseRequestSchema: () => createCourseRequestSchema,
  createDepartmentRequestSchema: () => createDepartmentRequestSchema,
  createEnrolmentsRequestSchema: () => createEnrolmentsRequestSchema,
  createFacultyAssignmentRequestSchema: () => createFacultyAssignmentRequestSchema,
  createFacultyRequestSchema: () => createFacultyRequestSchema,
  createProgrammeRequestSchema: () => createProgrammeRequestSchema,
  createSectionRequestSchema: () => createSectionRequestSchema,
  createStudentRequestSchema: () => createStudentRequestSchema,
  createTimetableEntryRequestSchema: () => createTimetableEntryRequestSchema,
  departmentDtoSchema: () => departmentDtoSchema,
  dropEnrolmentsRequestSchema: () => dropEnrolmentsRequestSchema,
  effectivePolicySchema: () => effectivePolicySchema,
  emailSchema: () => emailSchema,
  endFacultyAssignmentRequestSchema: () => endFacultyAssignmentRequestSchema,
  enrolmentDtoSchema: () => enrolmentDtoSchema,
  enrolmentMutationResultSchema: () => enrolmentMutationResultSchema,
  enrolmentStatusSchema: () => enrolmentStatusSchema,
  exportDatasetSchema: () => exportDatasetSchema,
  exportRequestSchema: () => exportRequestSchema,
  facultyActivityEntrySchema: () => facultyActivityEntrySchema,
  facultyAssignmentCardSchema: () => facultyAssignmentCardSchema,
  facultyAssignmentDtoSchema: () => facultyAssignmentDtoSchema,
  facultyAssignmentRoleSchema: () => facultyAssignmentRoleSchema,
  facultyDashboardSchema: () => facultyDashboardSchema,
  facultyMonitoringSchema: () => facultyMonitoringSchema,
  facultyProfileDtoSchema: () => facultyProfileDtoSchema,
  forgotPasswordRequestSchema: () => forgotPasswordRequestSchema,
  hasAnyPermission: () => hasAnyPermission,
  hasPermission: () => hasPermission,
  idSchema: () => idSchema,
  importCommitRequestSchema: () => importCommitRequestSchema,
  importJobStatusSchema: () => importJobStatusSchema,
  importKindSchema: () => importKindSchema,
  importPreviewRowSchema: () => importPreviewRowSchema,
  importPreviewSchema: () => importPreviewSchema,
  importRowErrorSchema: () => importRowErrorSchema,
  importSummarySchema: () => importSummarySchema,
  instantSchema: () => instantSchema,
  institutionProfileSchema: () => institutionProfileSchema,
  institutionalSettingsSchema: () => institutionalSettingsSchema,
  internalTotalSchema: () => internalTotalSchema,
  isPermission: () => isPermission,
  jobDtoSchema: () => jobDtoSchema,
  jobQueueHealthSchema: () => jobQueueHealthSchema,
  jobStatusSchema: () => jobStatusSchema,
  jobTypeSchema: () => jobTypeSchema,
  lifecycleSchema: () => lifecycleSchema,
  listAcademicTermsQuerySchema: () => listAcademicTermsQuerySchema,
  listAcademicYearsQuerySchema: () => listAcademicYearsQuerySchema,
  listAccountsQuerySchema: () => listAccountsQuerySchema,
  listAnnouncementsQuerySchema: () => listAnnouncementsQuerySchema,
  listAssessmentRevisionsQuerySchema: () => listAssessmentRevisionsQuerySchema,
  listAssessmentsQuerySchema: () => listAssessmentsQuerySchema,
  listAttendanceSessionsQuerySchema: () => listAttendanceSessionsQuerySchema,
  listAuditLogsQuerySchema: () => listAuditLogsQuerySchema,
  listBatchesQuerySchema: () => listBatchesQuerySchema,
  listCorrectionRequestsQuerySchema: () => listCorrectionRequestsQuerySchema,
  listCourseOfferingsQuerySchema: () => listCourseOfferingsQuerySchema,
  listCoursesQuerySchema: () => listCoursesQuerySchema,
  listDepartmentsQuerySchema: () => listDepartmentsQuerySchema,
  listEnrolmentsQuerySchema: () => listEnrolmentsQuerySchema,
  listFacultyAssignmentsQuerySchema: () => listFacultyAssignmentsQuerySchema,
  listFacultyQuerySchema: () => listFacultyQuerySchema,
  listImportsQuerySchema: () => listImportsQuerySchema,
  listJobsQuerySchema: () => listJobsQuerySchema,
  listNotificationsQuerySchema: () => listNotificationsQuerySchema,
  listProgrammesQuerySchema: () => listProgrammesQuerySchema,
  listQuerySchema: () => listQuerySchema,
  listReportsQuerySchema: () => listReportsQuerySchema,
  listSectionsQuerySchema: () => listSectionsQuerySchema,
  listStructureQuerySchema: () => listStructureQuerySchema,
  listStudentsQuerySchema: () => listStudentsQuerySchema,
  loginRequestSchema: () => loginRequestSchema,
  loginResponseSchema: () => loginResponseSchema,
  logoutResponseSchema: () => logoutResponseSchema,
  longTextSchema: () => longTextSchema,
  markAnnouncementReadRequestSchema: () => markAnnouncementReadRequestSchema,
  markEntrySchema: () => markEntrySchema,
  markNotificationsReadRequestSchema: () => markNotificationsReadRequestSchema,
  markNotificationsReadResponseSchema: () => markNotificationsReadResponseSchema,
  marksGridRowSchema: () => marksGridRowSchema,
  marksGridSchema: () => marksGridSchema,
  mediumTextSchema: () => mediumTextSchema,
  monitoringClassRowSchema: () => monitoringClassRowSchema,
  monitoringRunResultSchema: () => monitoringRunResultSchema,
  monitoringStatusValueSchema: () => monitoringStatusValueSchema,
  nameSchema: () => nameSchema,
  namedRefOptionalSchema: () => namedRefOptionalSchema,
  namedRefSchema: () => namedRefSchema,
  normaliseSearchTerm: () => normaliseSearchTerm,
  notificationDtoSchema: () => notificationDtoSchema,
  notificationIntentSchema: () => notificationIntentSchema,
  notificationPrioritySchema: () => notificationPrioritySchema,
  notificationTypeSchema: () => notificationTypeSchema,
  notificationUnreadCountSchema: () => notificationUnreadCountSchema,
  objectIdSchema: () => objectIdSchema,
  offeringModeSchema: () => offeringModeSchema,
  offeringRosterQuerySchema: () => offeringRosterQuerySchema,
  offeringRosterSchema: () => offeringRosterSchema,
  paginatedMetaSchema: () => paginatedMetaSchema,
  paginationMetaSchema: () => paginationMetaSchema,
  paginationQuerySchema: () => paginationQuerySchema,
  passwordResetAcceptedSchema: () => passwordResetAcceptedSchema,
  passwordResetStateSchema: () => passwordResetStateSchema,
  passwordSchema: () => passwordSchema,
  permissionOverridesSchema: () => permissionOverridesSchema,
  permissionSchema: () => permissionSchema,
  permissionsByGroup: () => permissionsByGroup,
  permissionsSchema: () => permissionsSchema,
  phoneSchema: () => phoneSchema,
  policyScopeSchema: () => policyScopeSchema,
  programmeDtoSchema: () => programmeDtoSchema,
  publishAssessmentRequestSchema: () => publishAssessmentRequestSchema,
  publishAssessmentResponseSchema: () => publishAssessmentResponseSchema,
  reasonSchema: () => reasonSchema,
  recordStatusSchema: () => recordStatusSchema,
  reminderStageSchema: () => reminderStageSchema,
  reminderStageValueSchema: () => reminderStageValueSchema,
  rescheduleClassRequestSchema: () => rescheduleClassRequestSchema,
  resetAccountPasswordRequestSchema: () => resetAccountPasswordRequestSchema,
  resetPasswordRequestSchema: () => resetPasswordRequestSchema,
  resolvePermissions: () => resolvePermissions,
  resultStatusSchema: () => resultStatusSchema,
  retentionSchema: () => retentionSchema,
  retryJobRequestSchema: () => retryJobRequestSchema,
  reviewCorrectionRequestSchema: () => reviewCorrectionRequestSchema,
  revokeSessionsRequestSchema: () => revokeSessionsRequestSchema,
  rolePermissionMatrixSchema: () => rolePermissionMatrixSchema,
  rosterEntrySchema: () => rosterEntrySchema,
  saveAssessmentResultsRequestSchema: () => saveAssessmentResultsRequestSchema,
  saveAssessmentResultsResponseSchema: () => saveAssessmentResultsResponseSchema,
  saveAttendanceRequestSchema: () => saveAttendanceRequestSchema,
  searchQuerySchema: () => searchQuerySchema,
  sectionDtoSchema: () => sectionDtoSchema,
  sessionResponseSchema: () => sessionResponseSchema,
  sessionRosterEntrySchema: () => sessionRosterEntrySchema,
  sessionSecuritySchema: () => sessionSecuritySchema,
  sessionSlotSchema: () => sessionSlotSchema,
  sessionStatusSchema: () => sessionStatusSchema,
  sessionSubmissionStateSchema: () => sessionSubmissionStateSchema,
  sessionUserSchema: () => sessionUserSchema,
  shortTextSchema: () => shortTextSchema,
  sortDirectionSchema: () => sortDirectionSchema,
  sortFieldSchema: () => sortFieldSchema,
  sortQuerySchema: () => sortQuerySchema,
  studentAssessmentResultSchema: () => studentAssessmentResultSchema,
  studentAssessmentsQuerySchema: () => studentAssessmentsQuerySchema,
  studentAssessmentsResponseSchema: () => studentAssessmentsResponseSchema,
  studentComponentViewSchema: () => studentComponentViewSchema,
  studentDashboardSchema: () => studentDashboardSchema,
  studentDashboardSubjectSchema: () => studentDashboardSubjectSchema,
  studentOfferingAssessmentsSchema: () => studentOfferingAssessmentsSchema,
  studentProfileDtoSchema: () => studentProfileDtoSchema,
  subjectAttendanceDetailSchema: () => subjectAttendanceDetailSchema,
  subjectAttendanceSummarySchema: () => subjectAttendanceSummarySchema,
  teachingAssignmentSummarySchema: () => teachingAssignmentSummarySchema,
  timestampsSchema: () => timestampsSchema,
  timetableEntryViewSchema: () => timetableEntryViewSchema,
  unpublishAssessmentRequestSchema: () => unpublishAssessmentRequestSchema,
  updateAcademicTermRequestSchema: () => updateAcademicTermRequestSchema,
  updateAcademicYearRequestSchema: () => updateAcademicYearRequestSchema,
  updateAccountPermissionsRequestSchema: () => updateAccountPermissionsRequestSchema,
  updateAccountStatusRequestSchema: () => updateAccountStatusRequestSchema,
  updateAnnouncementRequestSchema: () => updateAnnouncementRequestSchema,
  updateAssessmentRequestSchema: () => updateAssessmentRequestSchema,
  updateBatchRequestSchema: () => updateBatchRequestSchema,
  updateCourseOfferingRequestSchema: () => updateCourseOfferingRequestSchema,
  updateCourseRequestSchema: () => updateCourseRequestSchema,
  updateDepartmentRequestSchema: () => updateDepartmentRequestSchema,
  updateFacultyRequestSchema: () => updateFacultyRequestSchema,
  updateInstitutionalSettingsRequestSchema: () => updateInstitutionalSettingsRequestSchema,
  updateOwnProfileRequestSchema: () => updateOwnProfileRequestSchema,
  updateProgrammeRequestSchema: () => updateProgrammeRequestSchema,
  updateRolePermissionsRequestSchema: () => updateRolePermissionsRequestSchema,
  updateSectionRequestSchema: () => updateSectionRequestSchema,
  updateStudentRequestSchema: () => updateStudentRequestSchema,
  upsertAssessmentSchemeRequestSchema: () => upsertAssessmentSchemeRequestSchema,
  upsertAttendancePolicyRequestSchema: () => upsertAttendancePolicyRequestSchema,
  upsertCalendarEntryRequestSchema: () => upsertCalendarEntryRequestSchema,
  userRefSchema: () => userRefSchema,
  userRoleSchema: () => userRoleSchema,
  withdrawCorrectionRequestSchema: () => withdrawCorrectionRequestSchema
});
function buildPaginationMeta(page, pageSize, total) {
  const totalPages = total === 0 ? 1 : Math.ceil(total / pageSize);
  return {
    page,
    pageSize,
    total,
    totalPages,
    hasNextPage: page < totalPages,
    hasPreviousPage: page > 1
  };
}
function computePercentage(numerator, denominator, precision = 1) {
  if (denominator <= 0) return null;
  const factor = 10 ** precision;
  return Math.round(numerator / denominator * 100 * factor) / factor;
}
function normaliseSearchTerm(term) {
  return term.trim().replace(/\s+/g, " ").slice(0, 120);
}
function sortFieldSchema(fields) {
  return z.enum(fields);
}
function isPermission(value) {
  return PERMISSION_SET.has(value);
}
function resolvePermissions(role, roleBundle = DEFAULT_ROLE_PERMISSIONS[role], overrides = {}) {
  const effective = new Set(roleBundle.filter(isPermission));
  for (const key of overrides.granted ?? []) {
    if (isPermission(key)) effective.add(key);
  }
  for (const key of overrides.revoked ?? []) {
    effective.delete(key);
  }
  return [...effective];
}
function hasPermission(granted, required) {
  if (!granted || granted.length === 0) return false;
  const set = granted instanceof Set ? granted : new Set(granted);
  if (Array.isArray(required)) {
    return required.every((key) => set.has(key));
  }
  return set.has(required);
}
function hasAnyPermission(granted, required) {
  if (!granted || granted.length === 0) return false;
  const set = new Set(granted);
  return required.some((key) => set.has(key));
}
function permissionsByGroup(keys = PERMISSIONS) {
  const wanted = new Set(keys);
  return PERMISSION_GROUPS.map((group) => ({
    group,
    permissions: PERMISSION_CATALOGUE.filter((entry) => entry.group === group && wanted.has(entry.key))
  })).filter((section) => section.permissions.length > 0);
}
var USER_ROLES, userRoleSchema, ACCOUNT_STATUSES, accountStatusSchema, ACCOUNT_STATUS_LABELS, ATTENDANCE_STATUSES, attendanceStatusSchema, ATTENDANCE_STATUS_LABELS, SESSION_STATUSES, sessionStatusSchema, SESSION_SUBMISSION_STATES, sessionSubmissionStateSchema, ASSESSMENT_TYPES, assessmentTypeSchema, ASSESSMENT_TYPE_LABELS, ASSESSMENT_TYPE_SHORT_LABELS, ASSESSMENT_STATES, assessmentStateSchema, ASSESSMENT_STATE_LABELS, RESULT_STATUSES, resultStatusSchema, RESULT_STATUS_LABELS, ENROLMENT_STATUSES, enrolmentStatusSchema, FACULTY_ASSIGNMENT_ROLES, facultyAssignmentRoleSchema, FACULTY_ASSIGNMENT_ROLE_LABELS, RECORD_STATUSES, recordStatusSchema, CORRECTION_RESOURCE_TYPES, correctionResourceTypeSchema, CORRECTION_STATUSES, correctionStatusSchema, CORRECTION_STATUS_LABELS, ANNOUNCEMENT_STATES, announcementStateSchema, ANNOUNCEMENT_PRIORITIES, announcementPrioritySchema, ANNOUNCEMENT_AUDIENCES, announcementAudienceSchema, ANNOUNCEMENT_SCOPE_TYPES, announcementScopeTypeSchema, NOTIFICATION_TYPES, notificationTypeSchema, REMINDER_STAGES, reminderStageSchema, NOTIFICATION_PRIORITIES, notificationPrioritySchema, POLICY_SCOPES, policyScopeSchema, JOB_TYPES, jobTypeSchema, JOB_STATUSES, jobStatusSchema, IMPORT_KINDS, importKindSchema, SORT_DIRECTIONS, sortDirectionSchema, booleanQueryParamSchema, objectIdSchema, calendarDateSchema, instantSchema, clockTimeSchema, trimmed, shortTextSchema, nameSchema, mediumTextSchema, longTextSchema, reasonSchema, emailSchema, phoneSchema, PASSWORD_MIN_LENGTH, PASSWORD_MAX_LENGTH, passwordSchema, COMMON_PASSWORDS, MAX_PAGE_SIZE, DEFAULT_PAGE_SIZE, paginationQuerySchema, sortQuerySchema, searchQuerySchema, listQuerySchema, paginationMetaSchema, API_ERROR_CODES, API_ERROR_STATUS, apiFieldIssueSchema, apiErrorSchema, apiErrorResponseSchema, paginatedMetaSchema, IDEMPOTENCY_HEADER, REQUEST_ID_HEADER, CSRF_HEADER, CSRF_COOKIE, SESSION_COOKIE, BROWSER_SAFE_HEADERS, idSchema, timestampsSchema, lifecycleSchema, userRefSchema, namedRefSchema, namedRefOptionalSchema, PERMISSIONS, PERMISSION_GROUPS, PERMISSION_CATALOGUE, PERMISSION_SET, permissionSchema, permissionsSchema, permissionOverridesSchema, rolePermissionMatrixSchema, DEFAULT_ROLE_PERMISSIONS, loginRequestSchema, sessionUserSchema, sessionResponseSchema, changePasswordRequestSchema, forgotPasswordRequestSchema, resetPasswordRequestSchema, passwordResetAcceptedSchema, revokeSessionsRequestSchema, authSessionDtoSchema, loginResponseSchema, logoutResponseSchema, passwordResetStateSchema, studentProfileDtoSchema, facultyProfileDtoSchema, accountDtoSchema, createStudentRequestSchema, updateStudentRequestSchema, createFacultyRequestSchema, updateFacultyRequestSchema, updateAccountStatusRequestSchema, updateAccountPermissionsRequestSchema, resetAccountPasswordRequestSchema, STUDENT_SORT_FIELDS, FACULTY_SORT_FIELDS, listStudentsQuerySchema, listFacultyQuerySchema, listAccountsQuerySchema, updateOwnProfileRequestSchema, changeEmailRequestSchema, teachingAssignmentSummarySchema, departmentDtoSchema, createDepartmentRequestSchema, updateDepartmentRequestSchema, programmeDtoSchema, createProgrammeRequestSchema, updateProgrammeRequestSchema, academicYearDtoSchema, academicYearBaseSchema, createAcademicYearRequestSchema, updateAcademicYearRequestSchema, academicTermDtoSchema, academicTermBaseSchema, createAcademicTermRequestSchema, updateAcademicTermRequestSchema, batchDtoSchema, createBatchRequestSchema, updateBatchRequestSchema, sectionDtoSchema, createSectionRequestSchema, updateSectionRequestSchema, listStructureQuerySchema, academicStructureTreeSchema, listDepartmentsQuerySchema, listProgrammesQuerySchema, listAcademicYearsQuerySchema, listAcademicTermsQuerySchema, listBatchesQuerySchema, listSectionsQuerySchema, attendancePolicySchema, DEFAULT_ATTENDANCE_POLICY, attendancePolicyRecordSchema, upsertAttendancePolicyRequestSchema, assessmentComponentSchema, assessmentSchemeSchema, DEFAULT_ASSESSMENT_SCHEME, assessmentSchemeRecordSchema, upsertAssessmentSchemeRequestSchema, institutionProfileSchema, sessionSecuritySchema, DEFAULT_SESSION_SECURITY, retentionSchema, attendanceReminderFieldsSchema, attendanceReminderSettingsSchema, attendanceReminderPatchSchema, institutionalSettingsSchema, updateInstitutionalSettingsRequestSchema, updateRolePermissionsRequestSchema, effectivePolicySchema, COURSE_TYPES, courseTypeSchema, courseDtoSchema, createCourseRequestSchema, updateCourseRequestSchema, offeringModeSchema, courseOfferingDtoSchema, createCourseOfferingRequestSchema, updateCourseOfferingRequestSchema, COURSE_SORT_FIELDS, OFFERING_SORT_FIELDS, listCoursesQuerySchema, listCourseOfferingsQuerySchema, facultyAssignmentDtoSchema, createFacultyAssignmentRequestSchema, endFacultyAssignmentRequestSchema, listFacultyAssignmentsQuerySchema, enrolmentDtoSchema, createEnrolmentsRequestSchema, enrolmentMutationResultSchema, dropEnrolmentsRequestSchema, listEnrolmentsQuerySchema, offeringRosterQuerySchema, rosterEntrySchema, offeringRosterSchema, sessionSlotSchema, attendanceCountsSchema, attendanceSessionDtoSchema, attendanceRecordDtoSchema, sessionRosterEntrySchema, attendanceSessionDetailSchema, createAttendanceSessionRequestSchema, saveAttendanceRequestSchema, correctAttendanceRecordRequestSchema, cancelAttendanceSessionRequestSchema, attendanceSessionHistoryEntrySchema, listAttendanceSessionsQuerySchema, attendanceStandingSchema, attendanceRecoverySchema, subjectAttendanceSummarySchema, attendanceSummarySchema, attendanceHistoryEntrySchema, attendanceHistoryQuerySchema, subjectAttendanceDetailSchema, assessmentResultsSummarySchema, assessmentDefinitionDtoSchema, createAssessmentRequestSchema, updateAssessmentRequestSchema, assessmentResultDtoSchema, marksGridRowSchema, marksGridSchema, markEntrySchema, saveAssessmentResultsRequestSchema, saveAssessmentResultsResponseSchema, publishAssessmentRequestSchema, publishAssessmentResponseSchema, unpublishAssessmentRequestSchema, correctAssessmentResultRequestSchema, assessmentRevisionDtoSchema, studentAssessmentResultSchema, studentComponentViewSchema, internalTotalSchema, studentOfferingAssessmentsSchema, studentAssessmentsResponseSchema, ASSESSMENT_SORT_FIELDS, listAssessmentsQuerySchema, listAssessmentRevisionsQuerySchema, studentAssessmentsQuerySchema, announcementDtoSchema, createAnnouncementRequestSchema, updateAnnouncementRequestSchema, listAnnouncementsQuerySchema, markAnnouncementReadRequestSchema, notificationDtoSchema, notificationUnreadCountSchema, listNotificationsQuerySchema, markNotificationsReadRequestSchema, markNotificationsReadResponseSchema, notificationIntentSchema, BROADCAST_AUDIENCES, broadcastAudienceSchema, broadcastTargetSchema, broadcastNotificationRequestSchema, broadcastNotificationResponseSchema, broadcastPreviewSchema, correctionProposedValueSchema, correctionRequestDtoSchema, createCorrectionRequestSchema, reviewCorrectionRequestSchema, withdrawCorrectionRequestSchema, listCorrectionRequestsQuerySchema, AUDIT_ACTIONS, auditActionSchema, AUDIT_ACTION_LABELS, auditChangeSchema, auditLogDtoSchema, listAuditLogsQuerySchema, studentDashboardSubjectSchema, studentDashboardSchema, facultyAssignmentCardSchema, facultyActivityEntrySchema, facultyDashboardSchema, adminDashboardSchema, attendanceDistributionSchema, attendanceDistributionEntrySchema, courseAttendanceReportSchema, courseAssessmentReportSchema, attendanceShortageReportSchema, EXPORT_DATASETS, exportDatasetSchema, exportRequestSchema, INLINE_EXPORT_ROW_LIMIT, listReportsQuerySchema, IMPORT_COLUMN_SPECS, IMPORT_REQUIRED_COLUMNS, MAX_IMPORT_ROWS, MAX_IMPORT_FILE_BYTES, importRowErrorSchema, importPreviewRowSchema, importPreviewSchema, importCommitRequestSchema, importSummarySchema, listImportsQuerySchema, importJobStatusSchema, jobDtoSchema, listJobsQuerySchema, retryJobRequestSchema, jobQueueHealthSchema, DAY_OF_WEEK_LABELS, MONITORING_STATUS_VALUES, monitoringStatusValueSchema, monitoringClassRowSchema, facultyMonitoringSchema, createTimetableEntryRequestSchema, timetableEntryViewSchema, cancelClassRequestSchema, rescheduleClassRequestSchema, academicCalendarEntrySchema, upsertCalendarEntryRequestSchema, monitoringRunResultSchema, reminderStageValueSchema;
var init_dist = __esm({
  "../../packages/contracts/dist/index.js"() {
    USER_ROLES = ["student", "faculty", "admin"];
    userRoleSchema = z.enum(USER_ROLES);
    ACCOUNT_STATUSES = ["active", "invited", "suspended", "locked"];
    accountStatusSchema = z.enum(ACCOUNT_STATUSES);
    ACCOUNT_STATUS_LABELS = {
      active: "Active",
      invited: "Invitation pending",
      suspended: "Suspended",
      locked: "Locked"
    };
    ATTENDANCE_STATUSES = ["present", "absent", "late", "excused"];
    attendanceStatusSchema = z.enum(ATTENDANCE_STATUSES);
    ATTENDANCE_STATUS_LABELS = {
      present: "Present",
      absent: "Absent",
      late: "Late",
      excused: "Excused"
    };
    SESSION_STATUSES = ["held", "cancelled"];
    sessionStatusSchema = z.enum(SESSION_STATUSES);
    SESSION_SUBMISSION_STATES = ["draft", "submitted"];
    sessionSubmissionStateSchema = z.enum(SESSION_SUBMISSION_STATES);
    ASSESSMENT_TYPES = ["ct1", "ct2", "assignment"];
    assessmentTypeSchema = z.enum(ASSESSMENT_TYPES);
    ASSESSMENT_TYPE_LABELS = {
      ct1: "Class Test 1",
      ct2: "Class Test 2",
      assignment: "Assignment"
    };
    ASSESSMENT_TYPE_SHORT_LABELS = {
      ct1: "CT-1",
      ct2: "CT-2",
      assignment: "Assignment"
    };
    ASSESSMENT_STATES = ["draft", "published", "archived"];
    assessmentStateSchema = z.enum(ASSESSMENT_STATES);
    ASSESSMENT_STATE_LABELS = {
      draft: "Draft",
      published: "Published",
      archived: "Archived"
    };
    RESULT_STATUSES = ["graded", "absent", "not_submitted", "not_graded"];
    resultStatusSchema = z.enum(RESULT_STATUSES);
    RESULT_STATUS_LABELS = {
      graded: "Graded",
      absent: "Absent",
      not_submitted: "Not submitted",
      not_graded: "Not graded"
    };
    ENROLMENT_STATUSES = ["active", "dropped", "completed"];
    enrolmentStatusSchema = z.enum(ENROLMENT_STATUSES);
    FACULTY_ASSIGNMENT_ROLES = ["primary", "co_faculty"];
    facultyAssignmentRoleSchema = z.enum(FACULTY_ASSIGNMENT_ROLES);
    FACULTY_ASSIGNMENT_ROLE_LABELS = {
      primary: "Primary instructor",
      co_faculty: "Co-instructor"
    };
    RECORD_STATUSES = ["active", "archived"];
    recordStatusSchema = z.enum(RECORD_STATUSES);
    CORRECTION_RESOURCE_TYPES = ["attendance_record", "assessment_result"];
    correctionResourceTypeSchema = z.enum(CORRECTION_RESOURCE_TYPES);
    CORRECTION_STATUSES = ["pending", "approved", "rejected", "withdrawn"];
    correctionStatusSchema = z.enum(CORRECTION_STATUSES);
    CORRECTION_STATUS_LABELS = {
      pending: "Pending review",
      approved: "Approved",
      rejected: "Rejected",
      withdrawn: "Withdrawn"
    };
    ANNOUNCEMENT_STATES = ["draft", "published", "archived"];
    announcementStateSchema = z.enum(ANNOUNCEMENT_STATES);
    ANNOUNCEMENT_PRIORITIES = ["normal", "important", "urgent"];
    announcementPrioritySchema = z.enum(ANNOUNCEMENT_PRIORITIES);
    ANNOUNCEMENT_AUDIENCES = [
      "institution",
      "students",
      "faculty",
      "administrators"
    ];
    announcementAudienceSchema = z.enum(ANNOUNCEMENT_AUDIENCES);
    ANNOUNCEMENT_SCOPE_TYPES = [
      "none",
      "department",
      "programme",
      "batch",
      "section",
      "course_offering"
    ];
    announcementScopeTypeSchema = z.enum(ANNOUNCEMENT_SCOPE_TYPES);
    NOTIFICATION_TYPES = [
      "assessment_published",
      "assessment_corrected",
      "attendance_shortage",
      "attendance_corrected",
      "announcement",
      "correction_update",
      "administrative",
      "attendance_reminder",
      "attendance_digest"
    ];
    notificationTypeSchema = z.enum(NOTIFICATION_TYPES);
    REMINDER_STAGES = ["first", "second", "daily"];
    reminderStageSchema = z.enum(REMINDER_STAGES);
    NOTIFICATION_PRIORITIES = ["low", "normal", "high"];
    notificationPrioritySchema = z.enum(NOTIFICATION_PRIORITIES);
    POLICY_SCOPES = ["institution", "programme", "course_offering"];
    policyScopeSchema = z.enum(POLICY_SCOPES);
    JOB_TYPES = [
      "csv_import",
      "report_generation",
      "bulk_notification",
      "attendance_shortage_scan",
      "cache_reconciliation",
      "data_export",
      "maintenance"
    ];
    jobTypeSchema = z.enum(JOB_TYPES);
    JOB_STATUSES = ["queued", "running", "succeeded", "failed", "cancelled"];
    jobStatusSchema = z.enum(JOB_STATUSES);
    IMPORT_KINDS = ["students", "faculty", "enrolments", "faculty_assignments"];
    importKindSchema = z.enum(IMPORT_KINDS);
    SORT_DIRECTIONS = ["asc", "desc"];
    sortDirectionSchema = z.enum(SORT_DIRECTIONS);
    booleanQueryParamSchema = z.union([z.boolean(), z.enum(["true", "false", "1", "0"])]).transform((value) => value === true || value === "true" || value === "1");
    objectIdSchema = z.string().regex(/^[0-9a-fA-F]{24}$/, "Expected a 24-character hexadecimal identifier");
    calendarDateSchema = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "Expected a date in YYYY-MM-DD format");
    instantSchema = z.iso.datetime({ offset: true });
    clockTimeSchema = z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/, "Expected a 24-hour time in HH:mm format");
    trimmed = (min, max) => z.string().trim().min(min, `Must be at least ${min} character${min === 1 ? "" : "s"}`).max(max, `Must be at most ${max} characters`);
    shortTextSchema = trimmed(1, 80);
    nameSchema = trimmed(1, 120);
    mediumTextSchema = trimmed(1, 300);
    longTextSchema = trimmed(1, 5e3);
    reasonSchema = trimmed(3, 500);
    emailSchema = z.email().trim().toLowerCase().max(254);
    phoneSchema = z.string().trim().regex(/^[+0-9()\- ]{6,20}$/, "Enter a valid phone number");
    PASSWORD_MIN_LENGTH = 12;
    PASSWORD_MAX_LENGTH = 200;
    passwordSchema = z.string().min(PASSWORD_MIN_LENGTH, `Password must be at least ${PASSWORD_MIN_LENGTH} characters`).max(PASSWORD_MAX_LENGTH, `Password must be at most ${PASSWORD_MAX_LENGTH} characters`).refine((value) => /[a-z]/.test(value), "Include at least one lowercase letter").refine((value) => /[A-Z]/.test(value), "Include at least one uppercase letter").refine((value) => /[0-9]/.test(value), "Include at least one digit").refine(
      (value) => !COMMON_PASSWORDS.has(value.toLowerCase()),
      "This password is too common; choose something unique"
    );
    COMMON_PASSWORDS = /* @__PURE__ */ new Set([
      "password1234",
      "passwordpassword",
      "qwertyuiop123",
      "administrator1",
      "letmein12345",
      "welcome12345",
      "university123",
      "student12345",
      "changeme1234",
      "abcd1234abcd"
    ]);
    MAX_PAGE_SIZE = 200;
    DEFAULT_PAGE_SIZE = 25;
    paginationQuerySchema = z.object({
      page: z.coerce.number().int().min(1).default(1),
      pageSize: z.coerce.number().int().min(1).max(MAX_PAGE_SIZE).default(DEFAULT_PAGE_SIZE)
    });
    sortQuerySchema = z.object({
      sortBy: z.string().trim().min(1).max(64).optional(),
      sortDir: sortDirectionSchema.default("desc")
    });
    searchQuerySchema = z.object({
      search: z.string().trim().min(1).max(120).optional()
    });
    listQuerySchema = paginationQuerySchema.merge(sortQuerySchema).merge(searchQuerySchema);
    paginationMetaSchema = z.object({
      page: z.number().int().min(1),
      pageSize: z.number().int().min(1),
      total: z.number().int().min(0),
      totalPages: z.number().int().min(0),
      hasNextPage: z.boolean(),
      hasPreviousPage: z.boolean()
    });
    API_ERROR_CODES = [
      "VALIDATION_FAILED",
      "UNAUTHENTICATED",
      "SESSION_EXPIRED",
      "SESSION_INVALID",
      "PERMISSION_DENIED",
      "SCOPE_DENIED",
      "ACCOUNT_SUSPENDED",
      "ACCOUNT_LOCKED",
      "ACCOUNT_NOT_ACTIVE",
      "INVALID_CREDENTIALS",
      "PASSWORD_CHANGE_REQUIRED",
      "RATE_LIMITED",
      "NOT_FOUND",
      "CONFLICT",
      "DUPLICATE_RECORD",
      "REFERENTIAL_INTEGRITY",
      "ACADEMIC_RULE_VIOLATION",
      "RECORD_LOCKED",
      "ASSESSMENT_NOT_PUBLISHED",
      "INVALID_STATE_TRANSITION",
      "IDEMPOTENCY_KEY_REUSED",
      "PAYLOAD_TOO_LARGE",
      "UNSUPPORTED_MEDIA_TYPE",
      "DEPENDENCY_UNAVAILABLE",
      "SERVICE_DEGRADED",
      "INTERNAL_ERROR"
    ];
    API_ERROR_STATUS = {
      VALIDATION_FAILED: 422,
      UNAUTHENTICATED: 401,
      SESSION_EXPIRED: 401,
      SESSION_INVALID: 401,
      PERMISSION_DENIED: 403,
      SCOPE_DENIED: 403,
      ACCOUNT_SUSPENDED: 403,
      ACCOUNT_LOCKED: 423,
      ACCOUNT_NOT_ACTIVE: 403,
      INVALID_CREDENTIALS: 401,
      PASSWORD_CHANGE_REQUIRED: 403,
      RATE_LIMITED: 429,
      NOT_FOUND: 404,
      CONFLICT: 409,
      DUPLICATE_RECORD: 409,
      REFERENTIAL_INTEGRITY: 409,
      ACADEMIC_RULE_VIOLATION: 422,
      RECORD_LOCKED: 423,
      ASSESSMENT_NOT_PUBLISHED: 404,
      INVALID_STATE_TRANSITION: 409,
      IDEMPOTENCY_KEY_REUSED: 409,
      PAYLOAD_TOO_LARGE: 413,
      UNSUPPORTED_MEDIA_TYPE: 415,
      DEPENDENCY_UNAVAILABLE: 503,
      SERVICE_DEGRADED: 503,
      INTERNAL_ERROR: 500
    };
    apiFieldIssueSchema = z.object({
      path: z.string(),
      code: z.string(),
      message: z.string()
    });
    apiErrorSchema = z.object({
      code: z.enum(API_ERROR_CODES),
      message: z.string(),
      issues: z.array(apiFieldIssueSchema).optional(),
      requestId: z.string().optional(),
      details: z.record(z.string(), z.unknown()).optional()
    });
    apiErrorResponseSchema = z.object({ error: apiErrorSchema });
    paginatedMetaSchema = z.object({ pagination: paginationMetaSchema }).catchall(z.unknown());
    IDEMPOTENCY_HEADER = "idempotency-key";
    REQUEST_ID_HEADER = "x-request-id";
    CSRF_HEADER = "x-csrf-token";
    CSRF_COOKIE = "ams_csrf";
    SESSION_COOKIE = "ams_sid";
    BROWSER_SAFE_HEADERS = ["content-type", "accept"];
    idSchema = z.object({ id: objectIdSchema });
    timestampsSchema = z.object({
      createdAt: instantSchema,
      updatedAt: instantSchema
    });
    lifecycleSchema = z.object({
      status: recordStatusSchema,
      archivedAt: instantSchema.nullable(),
      archivedBy: objectIdSchema.nullable()
    });
    userRefSchema = z.object({
      id: objectIdSchema,
      name: z.string(),
      email: z.string().nullable(),
      photoUrl: z.string().nullable()
    });
    namedRefSchema = z.object({
      id: objectIdSchema,
      code: z.string(),
      name: z.string()
    });
    namedRefOptionalSchema = namedRefSchema.nullable();
    PERMISSIONS = [
      "academic:structure:read",
      "academic:structure:manage",
      "course:read",
      "course:manage",
      "offering:read",
      "offering:manage",
      "timetable:read",
      "timetable:manage",
      "assignment:read",
      "assignment:manage",
      "enrolment:read",
      "enrolment:manage",
      "attendance:read:self",
      "attendance:read:any",
      "attendance:session:create",
      "attendance:session:cancel",
      "attendance:record:write",
      "attendance:record:correct",
      "attendance:export",
      "assessment:read:self",
      "assessment:read:any",
      "assessment:define",
      "assessment:result:write",
      "assessment:result:publish",
      "assessment:result:unpublish",
      "assessment:result:correct",
      "assessment:export",
      "announcement:read",
      "announcement:manage",
      "user:read",
      "user:manage",
      "user:import",
      "report:read",
      "report:export",
      "correction:request",
      "correction:review",
      "audit:read",
      "settings:read",
      "settings:manage",
      "permission:manage",
      "job:read",
      "job:manage"
    ];
    PERMISSION_GROUPS = [
      "Academic structure",
      "Courses",
      "Timetable",
      "Attendance",
      "Internal assessment",
      "Communication",
      "Accounts",
      "Reporting",
      "Governance",
      "Operations"
    ];
    PERMISSION_CATALOGUE = [
      {
        key: "academic:structure:read",
        group: "Academic structure",
        label: "View academic structure",
        description: "Read departments, programmes, batches, sections, academic years and terms."
      },
      {
        key: "academic:structure:manage",
        group: "Academic structure",
        label: "Manage academic structure",
        description: "Create, edit and archive departments, programmes, batches, sections, years and terms."
      },
      {
        key: "timetable:read",
        group: "Timetable",
        label: "View timetables",
        description: "Read weekly class schedules, class occurrences and the academic calendar."
      },
      {
        key: "timetable:manage",
        group: "Timetable",
        label: "Manage timetables",
        description: "Create and edit class schedules, cancel or reschedule individual classes, set holidays, and run attendance monitoring."
      },
      {
        key: "course:read",
        group: "Courses",
        label: "View course catalogue",
        description: "Read course definitions and their credit structure."
      },
      {
        key: "course:manage",
        group: "Courses",
        label: "Manage course catalogue",
        description: "Create, edit and archive course definitions."
      },
      {
        key: "offering:read",
        group: "Courses",
        label: "View course offerings",
        description: "Read term-specific offerings, their sections and teaching scheme."
      },
      {
        key: "offering:manage",
        group: "Courses",
        label: "Manage course offerings",
        description: "Create, edit and archive course offerings for an academic term."
      },
      {
        key: "assignment:read",
        group: "Courses",
        label: "View faculty assignments",
        description: "Read which faculty member teaches which course offering."
      },
      {
        key: "assignment:manage",
        group: "Courses",
        label: "Manage faculty assignments",
        description: "Assign or remove faculty members from course offerings."
      },
      {
        key: "enrolment:read",
        group: "Courses",
        label: "View enrolments",
        description: "Read student rosters and enrolment records."
      },
      {
        key: "enrolment:manage",
        group: "Courses",
        label: "Manage enrolments",
        description: "Enrol or drop students on course offerings."
      },
      {
        key: "attendance:read:self",
        group: "Attendance",
        label: "View own attendance",
        description: "Read your own attendance summary, history and subject breakdown."
      },
      {
        key: "attendance:read:any",
        group: "Attendance",
        label: "View any attendance",
        description: "Read attendance for course offerings you are authorised for."
      },
      {
        key: "attendance:session:create",
        group: "Attendance",
        label: "Create attendance sessions",
        description: "Open a class session and record the roster against it."
      },
      {
        key: "attendance:session:cancel",
        group: "Attendance",
        label: "Cancel class sessions",
        description: "Mark a class as cancelled so it no longer counts for any student."
      },
      {
        key: "attendance:record:write",
        group: "Attendance",
        label: "Record attendance",
        description: "Mark present, absent, late or excused for enrolled students."
      },
      {
        key: "attendance:record:correct",
        group: "Attendance",
        label: "Correct attendance",
        description: "Amend submitted attendance after the class has been held."
      },
      {
        key: "attendance:export",
        group: "Attendance",
        label: "Export attendance",
        description: "Download attendance registers and summaries as CSV."
      },
      {
        key: "assessment:read:self",
        group: "Internal assessment",
        label: "View own results",
        description: "Read your own published CT-1, CT-2 and assignment marks."
      },
      {
        key: "assessment:read:any",
        group: "Internal assessment",
        label: "View any results",
        description: "Read assessment definitions and results for authorised offerings."
      },
      {
        key: "assessment:define",
        group: "Internal assessment",
        label: "Define assessments",
        description: "Create CT-1, CT-2 and assignment definitions with maximum marks."
      },
      {
        key: "assessment:result:write",
        group: "Internal assessment",
        label: "Enter marks",
        description: "Record or update marks as drafts for an assessment."
      },
      {
        key: "assessment:result:publish",
        group: "Internal assessment",
        label: "Publish results",
        description: "Publish an assessment so students can see their own marks."
      },
      {
        key: "assessment:result:unpublish",
        group: "Internal assessment",
        label: "Withdraw published results",
        description: "Return a published assessment to draft after a publication error."
      },
      {
        key: "assessment:result:correct",
        group: "Internal assessment",
        label: "Correct published marks",
        description: "Amend a mark after publication while retaining correction history."
      },
      {
        key: "assessment:export",
        group: "Internal assessment",
        label: "Export marks",
        description: "Download assessment marks and internal totals as CSV."
      },
      {
        key: "announcement:read",
        group: "Communication",
        label: "Read announcements",
        description: "Read announcements addressed to your role or academic scope."
      },
      {
        key: "announcement:manage",
        group: "Communication",
        label: "Manage announcements",
        description: "Draft, publish, archive and target academic announcements."
      },
      {
        key: "user:read",
        group: "Accounts",
        label: "View accounts",
        description: "Read student and faculty account records within scope."
      },
      {
        key: "user:manage",
        group: "Accounts",
        label: "Manage accounts",
        description: "Create, edit, suspend and reactivate student and faculty accounts."
      },
      {
        key: "user:import",
        group: "Accounts",
        label: "Import accounts in bulk",
        description: "Validate and commit CSV imports of accounts and enrolments."
      },
      {
        key: "report:read",
        group: "Reporting",
        label: "View academic reports",
        description: "Read course-level attendance and assessment summaries."
      },
      {
        key: "report:export",
        group: "Reporting",
        label: "Export academic reports",
        description: "Download academic reports for institutional record keeping."
      },
      {
        key: "correction:request",
        group: "Reporting",
        label: "Request corrections",
        description: "Raise a correction request for a locked attendance or marks record."
      },
      {
        key: "correction:review",
        group: "Governance",
        label: "Review correction requests",
        description: "Approve or reject requested corrections to locked academic records."
      },
      {
        key: "audit:read",
        group: "Governance",
        label: "Read audit trail",
        description: "Search the append-only audit log of academic and administrative changes."
      },
      {
        key: "settings:read",
        group: "Governance",
        label: "View institutional settings",
        description: "Read attendance policy, assessment scheme and institutional configuration."
      },
      {
        key: "settings:manage",
        group: "Governance",
        label: "Manage institutional settings",
        description: "Change attendance requirements, assessment rules and institutional configuration."
      },
      {
        key: "permission:manage",
        group: "Governance",
        label: "Manage permissions",
        description: "Change the permission bundle granted to each role."
      },
      {
        key: "job:read",
        group: "Operations",
        label: "View background jobs",
        description: "Read the status and failure detail of background processing jobs."
      },
      {
        key: "job:manage",
        group: "Operations",
        label: "Manage background jobs",
        description: "Retry, cancel or purge background processing jobs."
      }
    ];
    PERMISSION_SET = new Set(PERMISSIONS);
    permissionSchema = z.enum(PERMISSIONS);
    permissionsSchema = z.array(permissionSchema).max(PERMISSIONS.length);
    permissionOverridesSchema = z.object({
      granted: z.array(permissionSchema).max(PERMISSIONS.length).default([]),
      revoked: z.array(permissionSchema).max(PERMISSIONS.length).default([])
    }).refine(
      (value) => value.granted.every((key) => !value.revoked.includes(key)),
      { message: "A permission cannot be both granted and revoked" }
    );
    rolePermissionMatrixSchema = z.record(
      z.enum(["student", "faculty", "admin"]),
      z.array(permissionSchema).max(PERMISSIONS.length)
    );
    DEFAULT_ROLE_PERMISSIONS = {
      student: [
        "academic:structure:read",
        "course:read",
        "offering:read",
        "attendance:read:self",
        "assessment:read:self",
        "announcement:read",
        "timetable:read",
        "settings:read"
      ],
      faculty: [
        "academic:structure:read",
        "course:read",
        "offering:read",
        "assignment:read",
        "enrolment:read",
        "attendance:read:any",
        "timetable:read",
        "attendance:session:create",
        "attendance:session:cancel",
        "attendance:record:write",
        "attendance:record:correct",
        "attendance:export",
        "assessment:read:any",
        "assessment:define",
        "assessment:result:write",
        "assessment:result:publish",
        "assessment:export",
        "announcement:read",
        "announcement:manage",
        "user:read",
        "report:read",
        "report:export",
        "correction:request",
        "settings:read"
      ],
      admin: PERMISSIONS
    };
    loginRequestSchema = z.object({
      identifier: z.string().trim().min(3, "Enter your email or institutional ID").max(254),
      password: z.string().min(1, "Enter your password").max(200),
      rememberMe: z.boolean().default(false)
    });
    sessionUserSchema = z.object({
      id: objectIdSchema,
      email: z.string().nullable(),
      name: z.string(),
      roles: z.array(userRoleSchema).min(1),
      primaryRole: userRoleSchema,
      permissions: permissionsSchema,
      status: accountStatusSchema,
      mustChangePassword: z.boolean(),
      photoUrl: z.string().nullable(),
      enrollmentNumber: z.string().nullable(),
      employeeCode: z.string().nullable(),
      departmentName: z.string().nullable(),
      programmeName: z.string().nullable(),
      sectionName: z.string().nullable(),
      lastLoginAt: instantSchema.nullable()
    });
    sessionResponseSchema = z.object({
      user: sessionUserSchema,
      csrfToken: z.string(),
      expiresAt: instantSchema,
      degraded: z.boolean()
    });
    changePasswordRequestSchema = z.object({
      currentPassword: z.string().min(1, "Enter your current password").max(200),
      newPassword: passwordSchema
    }).refine((value) => value.currentPassword !== value.newPassword, {
      message: "Choose a password you have not used before",
      path: ["newPassword"]
    });
    forgotPasswordRequestSchema = z.object({
      email: z.email().trim().toLowerCase().max(254)
    });
    resetPasswordRequestSchema = z.object({
      token: z.string().min(20).max(512),
      newPassword: passwordSchema
    });
    passwordResetAcceptedSchema = z.object({
      accepted: z.literal(true),
      message: z.string()
    });
    revokeSessionsRequestSchema = z.object({
      reason: z.string().trim().min(3).max(300).optional()
    });
    authSessionDtoSchema = z.object({
      id: objectIdSchema,
      createdAt: instantSchema,
      lastSeenAt: instantSchema,
      expiresAt: instantSchema,
      ipAddress: z.string().nullable(),
      userAgent: z.string().nullable(),
      current: z.boolean()
    });
    loginResponseSchema = sessionResponseSchema;
    logoutResponseSchema = z.object({ success: z.literal(true) });
    passwordResetStateSchema = z.object({
      requested: z.literal(true),
      expiresAt: instantSchema
    });
    studentProfileDtoSchema = z.object({
      id: objectIdSchema,
      enrollmentNumber: z.string(),
      fullName: z.string(),
      email: z.string().nullable(),
      phone: z.string().nullable(),
      dateOfBirth: calendarDateSchema.nullable(),
      guardianName: z.string().nullable(),
      guardianPhone: z.string().nullable(),
      photoUrl: z.string().nullable(),
      admissionYear: z.number().int().min(1900).max(2200).nullable(),
      programme: namedRefOptionalSchema,
      batch: namedRefOptionalSchema,
      section: namedRefOptionalSchema,
      status: z.enum(["active", "graduated", "withdrawn", "archived"]),
      timestamps: timestampsSchema
    });
    facultyProfileDtoSchema = z.object({
      id: objectIdSchema,
      employeeCode: z.string(),
      fullName: z.string(),
      email: z.string().nullable(),
      phone: z.string().nullable(),
      designation: z.string().nullable(),
      joiningDate: calendarDateSchema.nullable(),
      photoUrl: z.string().nullable(),
      department: namedRefOptionalSchema,
      status: recordStatusSchema,
      timestamps: timestampsSchema
    });
    accountDtoSchema = z.object({
      id: objectIdSchema,
      email: z.string().nullable(),
      name: z.string(),
      roles: z.array(userRoleSchema).min(1),
      permissions: permissionsSchema,
      permissionOverrides: permissionOverridesSchema,
      status: accountStatusSchema,
      mustChangePassword: z.boolean(),
      lastLoginAt: instantSchema.nullable(),
      failedLoginAttempts: z.number().int().min(0),
      lockedUntil: instantSchema.nullable(),
      createdAt: instantSchema,
      updatedAt: instantSchema,
      student: studentProfileDtoSchema.nullable(),
      faculty: facultyProfileDtoSchema.nullable()
    });
    createStudentRequestSchema = z.object({
      fullName: nameSchema,
      email: emailSchema,
      enrollmentNumber: shortTextSchema,
      password: passwordSchema.optional(),
      requirePasswordChange: z.boolean().default(true),
      phone: phoneSchema.optional(),
      dateOfBirth: calendarDateSchema.optional(),
      guardianName: z.string().trim().max(120).optional(),
      guardianPhone: phoneSchema.optional(),
      admissionYear: z.coerce.number().int().min(1900).max(2200),
      programmeId: objectIdSchema,
      batchId: objectIdSchema,
      sectionId: objectIdSchema
    });
    updateStudentRequestSchema = z.object({
      fullName: nameSchema.optional(),
      email: emailSchema.optional(),
      phone: phoneSchema.nullable().optional(),
      dateOfBirth: calendarDateSchema.nullable().optional(),
      guardianName: z.string().trim().max(120).nullable().optional(),
      guardianPhone: phoneSchema.nullable().optional(),
      photoUrl: z.string().url().max(2048).nullable().optional(),
      sectionId: objectIdSchema.optional(),
      status: z.enum(["active", "graduated", "withdrawn", "archived"]).optional()
    }).refine((value) => Object.keys(value).length > 0, { message: "No changes supplied" });
    createFacultyRequestSchema = z.object({
      fullName: nameSchema,
      email: emailSchema,
      employeeCode: shortTextSchema,
      password: passwordSchema.optional(),
      requirePasswordChange: z.boolean().default(true),
      phone: phoneSchema.optional(),
      designation: z.string().trim().max(80).optional(),
      joiningDate: calendarDateSchema.optional(),
      departmentId: objectIdSchema
    });
    updateFacultyRequestSchema = z.object({
      fullName: nameSchema.optional(),
      email: emailSchema.optional(),
      phone: phoneSchema.nullable().optional(),
      designation: z.string().trim().max(80).nullable().optional(),
      joiningDate: calendarDateSchema.nullable().optional(),
      photoUrl: z.string().url().max(2048).nullable().optional(),
      departmentId: objectIdSchema.optional(),
      status: recordStatusSchema.optional()
    }).refine((value) => Object.keys(value).length > 0, { message: "No changes supplied" });
    updateAccountStatusRequestSchema = z.object({
      status: accountStatusSchema,
      reason: z.string().trim().min(3).max(300).optional()
    }).refine((value) => value.status === "active" || (value.reason?.length ?? 0) >= 3, {
      message: "A reason is required when suspending or locking an account",
      path: ["reason"]
    });
    updateAccountPermissionsRequestSchema = permissionOverridesSchema;
    resetAccountPasswordRequestSchema = z.object({
      newPassword: passwordSchema.optional(),
      requirePasswordChange: z.boolean().default(true)
    });
    STUDENT_SORT_FIELDS = [
      "createdAt",
      "updatedAt",
      "fullName",
      "enrollmentNumber",
      "admissionYear"
    ];
    FACULTY_SORT_FIELDS = [
      "createdAt",
      "updatedAt",
      "fullName",
      "employeeCode",
      "designation"
    ];
    listStudentsQuerySchema = listQuerySchema.extend({
      sortBy: z.enum(STUDENT_SORT_FIELDS).default("createdAt"),
      programmeId: objectIdSchema.optional(),
      batchId: objectIdSchema.optional(),
      sectionId: objectIdSchema.optional(),
      status: z.enum(["active", "graduated", "withdrawn", "archived"]).optional(),
      accountStatus: accountStatusSchema.optional()
    });
    listFacultyQuerySchema = listQuerySchema.extend({
      sortBy: z.enum(FACULTY_SORT_FIELDS).default("createdAt"),
      departmentId: objectIdSchema.optional(),
      status: recordStatusSchema.optional(),
      accountStatus: accountStatusSchema.optional()
    });
    listAccountsQuerySchema = listQuerySchema.extend({
      role: userRoleSchema.optional(),
      status: accountStatusSchema.optional()
    });
    updateOwnProfileRequestSchema = z.object({
      phone: phoneSchema.nullable().optional(),
      guardianName: z.string().trim().max(120).nullable().optional(),
      guardianPhone: phoneSchema.nullable().optional(),
      photoUrl: z.string().url().max(2048).nullable().optional()
    }).refine((value) => Object.keys(value).length > 0, { message: "No changes supplied" });
    changeEmailRequestSchema = z.object({
      email: emailSchema,
      currentPassword: z.string().min(1).max(200)
    });
    teachingAssignmentSummarySchema = z.object({
      courseOfferingId: objectIdSchema,
      courseCode: z.string(),
      courseTitle: z.string(),
      sectionName: z.string(),
      termName: z.string(),
      role: z.string(),
      enrolledStudents: z.number().int().min(0)
    });
    departmentDtoSchema = z.object({
      id: objectIdSchema,
      code: z.string(),
      name: z.string(),
      shortName: z.string().nullable(),
      head: namedRefOptionalSchema,
      status: recordStatusSchema,
      createdAt: instantSchema,
      updatedAt: instantSchema
    });
    createDepartmentRequestSchema = z.object({
      code: z.string().trim().min(2).max(16).toUpperCase(),
      name: z.string().trim().min(3).max(160),
      shortName: z.string().trim().max(40).optional(),
      headFacultyId: objectIdSchema.nullable().optional()
    });
    updateDepartmentRequestSchema = createDepartmentRequestSchema.partial();
    programmeDtoSchema = z.object({
      id: objectIdSchema,
      code: z.string(),
      name: z.string(),
      shortName: z.string().nullable(),
      department: namedRefOptionalSchema,
      durationYears: z.number().int().min(1).max(8),
      totalTerms: z.number().int().min(1).max(16).nullable(),
      status: recordStatusSchema,
      createdAt: instantSchema,
      updatedAt: instantSchema
    });
    createProgrammeRequestSchema = z.object({
      code: z.string().trim().min(2).max(24).toUpperCase(),
      name: z.string().trim().min(3).max(160),
      shortName: z.string().trim().max(40).optional(),
      departmentId: objectIdSchema,
      durationYears: z.coerce.number().int().min(1).max(8),
      totalTerms: z.coerce.number().int().min(1).max(16).nullable().optional()
    });
    updateProgrammeRequestSchema = createProgrammeRequestSchema.partial();
    academicYearDtoSchema = z.object({
      id: objectIdSchema,
      name: z.string(),
      code: z.string(),
      startDate: calendarDateSchema,
      endDate: calendarDateSchema,
      isCurrent: z.boolean(),
      status: recordStatusSchema,
      createdAt: instantSchema,
      updatedAt: instantSchema
    });
    academicYearBaseSchema = z.object({
      code: z.string().trim().min(4).max(16),
      name: z.string().trim().min(4).max(60),
      startDate: calendarDateSchema,
      endDate: calendarDateSchema,
      isCurrent: z.boolean().default(false)
    });
    createAcademicYearRequestSchema = academicYearBaseSchema.refine(
      (value) => value.startDate < value.endDate,
      { message: "The end date must be after the start date", path: ["endDate"] }
    );
    updateAcademicYearRequestSchema = academicYearBaseSchema.partial();
    academicTermDtoSchema = z.object({
      id: objectIdSchema,
      name: z.string(),
      code: z.string(),
      academicYear: namedRefOptionalSchema,
      sequence: z.number().int().min(1).max(12),
      startDate: calendarDateSchema,
      endDate: calendarDateSchema,
      isCurrent: z.boolean(),
      status: recordStatusSchema,
      createdAt: instantSchema,
      updatedAt: instantSchema
    });
    academicTermBaseSchema = z.object({
      academicYearId: objectIdSchema,
      code: z.string().trim().min(2).max(24),
      name: z.string().trim().min(2).max(80),
      sequence: z.coerce.number().int().min(1).max(12),
      startDate: calendarDateSchema,
      endDate: calendarDateSchema,
      isCurrent: z.boolean().default(false)
    });
    createAcademicTermRequestSchema = academicTermBaseSchema.refine((value) => value.startDate < value.endDate, {
      message: "The end date must be after the start date",
      path: ["endDate"]
    });
    updateAcademicTermRequestSchema = academicTermBaseSchema.omit({ academicYearId: true }).partial();
    batchDtoSchema = z.object({
      id: objectIdSchema,
      code: z.string(),
      name: z.string(),
      programme: namedRefOptionalSchema,
      admissionYear: z.number().int().min(1900).max(2200),
      expectedGraduationYear: z.number().int().min(1900).max(2300).nullable(),
      status: recordStatusSchema,
      createdAt: instantSchema,
      updatedAt: instantSchema
    });
    createBatchRequestSchema = z.object({
      code: z.string().trim().min(2).max(32),
      name: z.string().trim().min(2).max(80),
      programmeId: objectIdSchema,
      admissionYear: z.coerce.number().int().min(1900).max(2200),
      expectedGraduationYear: z.coerce.number().int().min(1900).max(2300).nullable().optional()
    });
    updateBatchRequestSchema = createBatchRequestSchema.partial();
    sectionDtoSchema = z.object({
      id: objectIdSchema,
      name: z.string(),
      code: z.string(),
      batch: namedRefOptionalSchema,
      programme: namedRefOptionalSchema,
      capacity: z.number().int().min(1).max(2e3).nullable(),
      advisor: namedRefOptionalSchema,
      studentCount: z.number().int().min(0),
      status: recordStatusSchema,
      createdAt: instantSchema,
      updatedAt: instantSchema
    });
    createSectionRequestSchema = z.object({
      batchId: objectIdSchema,
      code: z.string().trim().min(1).max(32),
      name: z.string().trim().min(1).max(60),
      capacity: z.coerce.number().int().min(1).max(2e3).nullable().optional(),
      advisorFacultyId: objectIdSchema.nullable().optional()
    });
    updateSectionRequestSchema = createSectionRequestSchema.omit({ batchId: true }).partial();
    listStructureQuerySchema = listQuerySchema.extend({
      status: recordStatusSchema.optional(),
      departmentId: objectIdSchema.optional(),
      programmeId: objectIdSchema.optional(),
      academicYearId: objectIdSchema.optional(),
      batchId: objectIdSchema.optional()
    });
    academicStructureTreeSchema = z.object({
      departments: z.array(departmentDtoSchema),
      programmes: z.array(programmeDtoSchema),
      academicYears: z.array(academicYearDtoSchema),
      academicTerms: z.array(academicTermDtoSchema),
      batches: z.array(batchDtoSchema),
      sections: z.array(sectionDtoSchema),
      currentTerm: academicTermDtoSchema.nullable(),
      generatedAt: instantSchema
    });
    listDepartmentsQuerySchema = listQuerySchema;
    listProgrammesQuerySchema = listQuerySchema.extend({
      departmentId: objectIdSchema.optional()
    });
    listAcademicYearsQuerySchema = listQuerySchema;
    listAcademicTermsQuerySchema = listQuerySchema.extend({
      academicYearId: objectIdSchema.optional()
    });
    listBatchesQuerySchema = listQuerySchema.extend({
      programmeId: objectIdSchema.optional()
    });
    listSectionsQuerySchema = listQuerySchema.extend({
      batchId: objectIdSchema.optional(),
      programmeId: objectIdSchema.optional()
    });
    attendancePolicySchema = z.object({
      minimumAttendancePercentage: z.number().min(0).max(100).default(75),
      lateCountsAsPresent: z.boolean().default(true),
      excusedExcludedFromConducted: z.boolean().default(true),
      correctionWindowHours: z.number().int().min(0).max(24 * 30).default(72),
      lockAfterCorrectionWindow: z.boolean().default(true),
      draftSessionsAffectStudents: z.literal(false).default(false),
      notifyOnShortage: z.boolean().default(true),
      shortageWarningMarginPercent: z.number().min(0).max(25).default(5)
    });
    DEFAULT_ATTENDANCE_POLICY = attendancePolicySchema.parse({});
    attendancePolicyRecordSchema = z.object({
      id: objectIdSchema,
      name: z.string(),
      scope: policyScopeSchema,
      scopeRefId: objectIdSchema.nullable(),
      scopeLabel: namedRefOptionalSchema,
      policy: attendancePolicySchema,
      status: recordStatusSchema,
      updatedAt: instantSchema
    }).superRefine((value, ctx) => {
      if (value.scope !== "institution" && !value.scopeRefId) {
        ctx.addIssue({
          code: "custom",
          path: ["scopeRefId"],
          message: "A programme or course offering is required for this scope"
        });
      }
      if (value.scope === "institution" && value.scopeRefId) {
        ctx.addIssue({
          code: "custom",
          path: ["scopeRefId"],
          message: "Institution-wide policies must not reference a specific record"
        });
      }
    });
    upsertAttendancePolicyRequestSchema = z.object({
      name: z.string().trim().min(3).max(120),
      scope: policyScopeSchema,
      scopeRefId: objectIdSchema.nullable().default(null),
      policy: attendancePolicySchema
    }).superRefine((value, ctx) => {
      if (value.scope !== "institution" && !value.scopeRefId) {
        ctx.addIssue({ code: "custom", path: ["scopeRefId"], message: "Select a scope record" });
      }
    });
    assessmentComponentSchema = z.object({
      key: z.string().trim().min(1).max(40).regex(/^[a-z0-9_]+$/, "Use lowercase letters, digits and underscores"),
      type: assessmentTypeSchema,
      label: z.string().trim().min(1).max(60),
      weightagePercent: z.number().min(0).max(100),
      defaultMaxMarks: z.number().positive().max(1e3),
      requiredCount: z.number().int().min(1).max(50).default(1),
      bestOfCount: z.number().int().min(1).max(50).nullable().default(null),
      missingTreatment: z.enum(["zero", "exclude"]).default("zero"),
      requireComplete: z.boolean().default(false)
    }).refine(
      (value) => value.bestOfCount === null || value.bestOfCount <= value.requiredCount,
      { message: "\u201CBest of\u201D cannot exceed the number of assessments required", path: ["bestOfCount"] }
    );
    assessmentSchemeSchema = z.object({
      components: z.array(assessmentComponentSchema).min(1).max(12),
      rounding: z.enum(["none", "half_up", "floor"]).default("half_up"),
      roundingPrecision: z.number().int().min(0).max(2).default(2),
      requireAllComponentsPublished: z.boolean().default(false)
    }).superRefine((value, ctx) => {
      const keys = /* @__PURE__ */ new Set();
      for (const [index, component] of value.components.entries()) {
        if (keys.has(component.key)) {
          ctx.addIssue({
            code: "custom",
            path: ["components", index, "key"],
            message: "Component keys must be unique"
          });
        }
        keys.add(component.key);
      }
      const total = value.components.reduce((sum, c) => sum + c.weightagePercent, 0);
      if (total > 100.0001) {
        ctx.addIssue({
          code: "custom",
          path: ["components"],
          message: `Component weightage totals ${total}%, which exceeds 100%`
        });
      }
    });
    DEFAULT_ASSESSMENT_SCHEME = assessmentSchemeSchema.parse({
      components: [
        {
          key: "ct1",
          type: "ct1",
          label: "Class Test 1",
          weightagePercent: 15,
          defaultMaxMarks: 20,
          requiredCount: 1,
          missingTreatment: "zero"
        },
        {
          key: "ct2",
          type: "ct2",
          label: "Class Test 2",
          weightagePercent: 15,
          defaultMaxMarks: 20,
          requiredCount: 1,
          missingTreatment: "zero"
        },
        {
          key: "assignments",
          type: "assignment",
          label: "Assignments",
          weightagePercent: 20,
          defaultMaxMarks: 10,
          requiredCount: 3,
          bestOfCount: 2,
          missingTreatment: "zero"
        }
      ]
    });
    assessmentSchemeRecordSchema = z.object({
      id: objectIdSchema,
      name: z.string(),
      scope: policyScopeSchema,
      scopeRefId: objectIdSchema.nullable(),
      scopeLabel: namedRefOptionalSchema,
      scheme: assessmentSchemeSchema,
      status: recordStatusSchema,
      updatedAt: instantSchema
    });
    upsertAssessmentSchemeRequestSchema = z.object({
      name: z.string().trim().min(3).max(120),
      scope: policyScopeSchema,
      scopeRefId: objectIdSchema.nullable().default(null),
      scheme: assessmentSchemeSchema
    });
    institutionProfileSchema = z.object({
      name: z.string().trim().min(3).max(160),
      shortName: z.string().trim().min(2).max(40),
      timezone: z.string().trim().min(3).max(64),
      locale: z.string().trim().min(2).max(16),
      academicCalendarStartMonth: z.number().int().min(1).max(12),
      contactEmail: z.string().trim().max(254).nullable().default(null)
    });
    sessionSecuritySchema = z.object({
      idleTimeoutMinutes: z.number().int().min(5).max(24 * 60).default(60),
      absoluteTimeoutHours: z.number().int().min(1).max(24 * 30).default(12),
      rememberMeTimeoutDays: z.number().int().min(1).max(90).default(14),
      maxFailedLoginAttempts: z.number().int().min(3).max(50).default(8),
      lockoutMinutes: z.number().int().min(1).max(24 * 60).default(15),
      rotateSessionOnPrivilegeChange: z.boolean().default(true)
    });
    DEFAULT_SESSION_SECURITY = sessionSecuritySchema.parse({});
    retentionSchema = z.object({
      auditLogRetentionDays: z.number().int().min(0).max(3650).default(1825),
      jobRetentionDays: z.number().int().min(1).max(365).default(30),
      notificationRetentionDays: z.number().int().min(7).max(730).default(180),
      idempotencyRetentionHours: z.number().int().min(1).max(168).default(24)
    });
    attendanceReminderFieldsSchema = z.object({
      graceMinutes: z.number().int().min(0).max(720).default(15),
      firstReminderMinutes: z.number().int().min(0).max(720).default(15),
      secondReminderMinutes: z.number().int().min(1).max(2880).default(120),
      dailySummaryTime: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/, "Use a 24-hour time such as 18:00").default("18:00"),
      enabled: z.boolean().default(true),
      occurrenceHorizonDays: z.number().int().min(1).max(120).default(28)
    });
    attendanceReminderSettingsSchema = attendanceReminderFieldsSchema.refine((value) => value.firstReminderMinutes >= value.graceMinutes, {
      message: "The first reminder cannot precede the end of the grace period",
      path: ["firstReminderMinutes"]
    }).refine((value) => value.secondReminderMinutes > value.firstReminderMinutes, {
      message: "The second reminder must come after the first",
      path: ["secondReminderMinutes"]
    });
    attendanceReminderPatchSchema = attendanceReminderFieldsSchema.partial();
    institutionalSettingsSchema = z.object({
      institution: institutionProfileSchema,
      security: sessionSecuritySchema,
      retention: retentionSchema,
      permissions: rolePermissionMatrixSchema,
      attendanceShortageMessage: z.string().trim().max(500),
      reminders: attendanceReminderSettingsSchema,
      updatedAt: instantSchema
    });
    updateInstitutionalSettingsRequestSchema = z.object({
      institution: institutionProfileSchema.partial().optional(),
      security: sessionSecuritySchema.partial().optional(),
      retention: retentionSchema.partial().optional(),
      permissions: rolePermissionMatrixSchema.optional(),
      attendanceShortageMessage: z.string().trim().max(500).optional(),
      reminders: attendanceReminderPatchSchema.optional()
    }).refine((value) => Object.keys(value).length > 0, { message: "No changes supplied" });
    updateRolePermissionsRequestSchema = z.object({
      role: z.enum(["student", "faculty", "admin"]),
      permissions: z.array(z.string()).max(200),
      reason: z.string().trim().min(3).max(300)
    });
    effectivePolicySchema = z.object({
      attendance: attendancePolicySchema,
      assessmentScheme: assessmentSchemeSchema,
      attendanceSource: policyScopeSchema,
      assessmentSchemeSource: policyScopeSchema
    });
    COURSE_TYPES = ["theory", "practical", "project", "tutorial"];
    courseTypeSchema = z.enum(COURSE_TYPES);
    courseDtoSchema = z.object({
      id: objectIdSchema,
      code: z.string(),
      title: z.string(),
      description: z.string().nullable(),
      department: namedRefOptionalSchema,
      credits: z.number().min(0).max(30),
      courseType: courseTypeSchema,
      contactHoursPerWeek: z.number().min(0).max(40).nullable(),
      status: recordStatusSchema,
      offeringCount: z.number().int().min(0),
      createdAt: instantSchema,
      updatedAt: instantSchema
    });
    createCourseRequestSchema = z.object({
      code: z.string().trim().min(2).max(24).toUpperCase(),
      title: z.string().trim().min(2).max(200),
      description: z.string().trim().max(2e3).optional(),
      departmentId: objectIdSchema,
      credits: z.coerce.number().min(0).max(30),
      courseType: courseTypeSchema.default("theory"),
      contactHoursPerWeek: z.coerce.number().min(0).max(40).nullable().optional()
    });
    updateCourseRequestSchema = createCourseRequestSchema.partial();
    offeringModeSchema = z.enum(["lecture", "lab", "tutorial", "project"]);
    courseOfferingDtoSchema = z.object({
      id: objectIdSchema,
      course: namedRefOptionalSchema,
      courseTitle: z.string(),
      credits: z.number(),
      mode: offeringModeSchema,
      term: namedRefOptionalSchema,
      section: namedRefOptionalSchema,
      batch: namedRefOptionalSchema,
      programme: namedRefOptionalSchema,
      department: namedRefOptionalSchema,
      instructors: z.array(
        z.object({
          assignmentId: objectIdSchema,
          faculty: userRefSchema,
          role: facultyAssignmentRoleSchema,
          assignedAt: instantSchema
        })
      ),
      enrolledCount: z.number().int().min(0),
      assessmentSchemeOverride: assessmentSchemeSchema.nullable(),
      attendancePolicyOverrideId: objectIdSchema.nullable(),
      status: recordStatusSchema,
      createdAt: instantSchema,
      updatedAt: instantSchema
    });
    createCourseOfferingRequestSchema = z.object({
      courseId: objectIdSchema,
      termId: objectIdSchema,
      sectionId: objectIdSchema,
      mode: offeringModeSchema.default("lecture"),
      credits: z.coerce.number().min(0).max(30).optional(),
      assessmentSchemeOverride: assessmentSchemeSchema.nullable().optional(),
      attendancePolicyOverrideId: objectIdSchema.nullable().optional(),
      facultyAssignments: z.array(
        z.object({
          facultyUserId: objectIdSchema,
          role: facultyAssignmentRoleSchema.default("primary")
        })
      ).max(10).optional()
    }).refine(
      (value) => !value.facultyAssignments || new Set(value.facultyAssignments.map((a) => a.role)).size === value.facultyAssignments.length,
      { message: "Only one instructor may hold each role on an offering", path: ["facultyAssignments"] }
    );
    updateCourseOfferingRequestSchema = z.object({
      mode: offeringModeSchema.optional(),
      credits: z.coerce.number().min(0).max(30).optional(),
      assessmentSchemeOverride: assessmentSchemeSchema.nullable().optional(),
      attendancePolicyOverrideId: objectIdSchema.nullable().optional()
    }).refine((value) => Object.keys(value).length > 0, { message: "No changes supplied" });
    COURSE_SORT_FIELDS = ["createdAt", "updatedAt", "code", "title", "credits"];
    OFFERING_SORT_FIELDS = ["createdAt", "updatedAt"];
    listCoursesQuerySchema = listQuerySchema.extend({
      sortBy: z.enum(COURSE_SORT_FIELDS).default("code"),
      sortDir: z.enum(["asc", "desc"]).default("asc"),
      departmentId: objectIdSchema.optional(),
      courseType: courseTypeSchema.optional(),
      status: recordStatusSchema.optional()
    });
    listCourseOfferingsQuerySchema = listQuerySchema.extend({
      sortBy: z.enum(OFFERING_SORT_FIELDS).default("createdAt"),
      termId: objectIdSchema.optional(),
      sectionId: objectIdSchema.optional(),
      programmeId: objectIdSchema.optional(),
      courseId: objectIdSchema.optional(),
      facultyUserId: objectIdSchema.optional(),
      status: recordStatusSchema.optional(),
      mine: booleanQueryParamSchema.default(false)
    });
    facultyAssignmentDtoSchema = z.object({
      id: objectIdSchema,
      offering: z.object({
        id: objectIdSchema,
        courseCode: z.string(),
        courseTitle: z.string(),
        termName: z.string(),
        sectionName: z.string()
      }),
      faculty: userRefSchema,
      facultyDepartment: namedRefOptionalSchema,
      role: facultyAssignmentRoleSchema,
      assignedAt: instantSchema,
      assignedBy: userRefSchema.nullable(),
      isActive: z.boolean(),
      createdAt: instantSchema
    });
    createFacultyAssignmentRequestSchema = z.object({
      courseOfferingId: objectIdSchema,
      facultyUserId: objectIdSchema,
      role: facultyAssignmentRoleSchema.default("primary"),
      replaceExisting: z.boolean().default(false)
    });
    endFacultyAssignmentRequestSchema = z.object({
      reason: reasonSchema,
      effectiveFrom: instantSchema.optional()
    });
    listFacultyAssignmentsQuerySchema = listQuerySchema.extend({
      termId: objectIdSchema.optional(),
      courseOfferingId: objectIdSchema.optional(),
      facultyUserId: objectIdSchema.optional(),
      departmentId: objectIdSchema.optional(),
      role: facultyAssignmentRoleSchema.optional(),
      activeOnly: booleanQueryParamSchema.default(true)
    });
    enrolmentDtoSchema = z.object({
      id: objectIdSchema,
      student: z.object({
        id: objectIdSchema,
        enrollmentNumber: z.string(),
        fullName: z.string(),
        sectionName: z.string().nullable()
      }),
      offering: z.object({
        id: objectIdSchema,
        courseCode: z.string(),
        courseTitle: z.string(),
        termName: z.string(),
        sectionName: z.string()
      }),
      status: enrolmentStatusSchema,
      enrolledAt: instantSchema,
      enrolledBy: userRefSchema.nullable(),
      droppedAt: instantSchema.nullable(),
      dropReason: z.string().nullable(),
      createdAt: instantSchema,
      updatedAt: instantSchema
    });
    createEnrolmentsRequestSchema = z.object({
      courseOfferingId: objectIdSchema,
      studentUserIds: z.array(objectIdSchema).max(2e3).optional(),
      enrollWholeSection: z.boolean().default(false)
    }).refine((value) => value.enrollWholeSection || (value.studentUserIds?.length ?? 0) > 0, {
      message: "Select students or enrol the whole section"
    });
    enrolmentMutationResultSchema = z.object({
      created: z.number().int().min(0),
      alreadyEnrolled: z.number().int().min(0),
      skipped: z.array(z.object({ studentUserId: objectIdSchema, reason: z.string() })),
      total: z.number().int().min(0)
    });
    dropEnrolmentsRequestSchema = z.object({
      enrolmentIds: z.array(objectIdSchema).min(1).max(2e3),
      reason: reasonSchema
    });
    listEnrolmentsQuerySchema = listQuerySchema.extend({
      courseOfferingId: objectIdSchema.optional(),
      studentUserId: objectIdSchema.optional(),
      programmeId: objectIdSchema.optional(),
      sectionId: objectIdSchema.optional(),
      termId: objectIdSchema.optional(),
      status: enrolmentStatusSchema.optional()
    });
    offeringRosterQuerySchema = z.object({
      includeDropped: booleanQueryParamSchema.default(false),
      search: z.string().trim().max(120).optional()
    });
    rosterEntrySchema = z.object({
      enrolmentId: objectIdSchema,
      studentUserId: objectIdSchema,
      enrollmentNumber: z.string(),
      fullName: z.string(),
      photoUrl: z.string().nullable(),
      sectionName: z.string().nullable(),
      status: enrolmentStatusSchema,
      rollNumber: z.string().nullable()
    });
    offeringRosterSchema = z.object({
      offering: z.object({
        id: objectIdSchema,
        courseCode: z.string(),
        courseTitle: z.string(),
        termName: z.string(),
        sectionName: z.string(),
        credits: z.number()
      }),
      students: z.array(rosterEntrySchema),
      total: z.number().int().min(0),
      generatedAt: instantSchema
    });
    sessionSlotSchema = z.string().trim().min(1, "Enter a period or slot label").max(20, "Slot labels are at most 20 characters");
    attendanceCountsSchema = z.object({
      total: z.number().int().min(0),
      present: z.number().int().min(0),
      absent: z.number().int().min(0),
      late: z.number().int().min(0),
      excused: z.number().int().min(0),
      unmarked: z.number().int().min(0)
    });
    attendanceSessionDtoSchema = z.object({
      id: objectIdSchema,
      offering: z.object({
        id: objectIdSchema,
        courseCode: z.string(),
        courseTitle: z.string(),
        sectionName: z.string(),
        termName: z.string()
      }),
      date: calendarDateSchema,
      slot: z.string(),
      startTime: z.string().nullable(),
      endTime: z.string().nullable(),
      status: sessionStatusSchema,
      submissionState: sessionSubmissionStateSchema,
      topic: z.string().nullable(),
      counts: attendanceCountsSchema,
      markedBy: userRefSchema.nullable(),
      submittedAt: instantSchema.nullable(),
      cancelledAt: instantSchema.nullable(),
      cancelledBy: userRefSchema.nullable(),
      cancellationReason: z.string().nullable(),
      isLocked: z.boolean(),
      canEdit: z.boolean(),
      version: z.number().int().min(0),
      createdAt: instantSchema,
      updatedAt: instantSchema
    });
    attendanceRecordDtoSchema = z.object({
      id: objectIdSchema,
      sessionId: objectIdSchema,
      student: z.object({
        id: objectIdSchema,
        enrollmentNumber: z.string(),
        fullName: z.string()
      }),
      status: attendanceStatusSchema,
      countsAsAttended: z.boolean(),
      markedAt: instantSchema,
      markedBy: userRefSchema.nullable(),
      correctedAt: instantSchema.nullable(),
      correctedBy: userRefSchema.nullable(),
      correctionReason: z.string().nullable(),
      version: z.number().int().min(0)
    });
    sessionRosterEntrySchema = z.object({
      enrolmentId: objectIdSchema,
      studentUserId: objectIdSchema,
      enrollmentNumber: z.string(),
      fullName: z.string(),
      photoUrl: z.string().nullable(),
      rollNumber: z.string().nullable(),
      status: attendanceStatusSchema.nullable(),
      recordId: objectIdSchema.nullable(),
      version: z.number().int().min(0).nullable()
    });
    attendanceSessionDetailSchema = z.object({
      session: attendanceSessionDtoSchema,
      roster: z.array(sessionRosterEntrySchema),
      policy: attendancePolicySchema
    });
    createAttendanceSessionRequestSchema = z.object({
      courseOfferingId: objectIdSchema,
      date: calendarDateSchema,
      slot: sessionSlotSchema,
      startTime: clockTimeSchema.optional(),
      endTime: clockTimeSchema.optional(),
      topic: z.string().trim().max(200).optional()
    });
    saveAttendanceRequestSchema = z.object({
      mode: z.enum(["draft", "submit"]),
      records: z.array(
        z.object({
          studentUserId: objectIdSchema,
          status: attendanceStatusSchema
        })
      ).min(1, "Mark at least one student").max(2e3),
      expectedVersion: z.number().int().min(0).optional(),
      session: createAttendanceSessionRequestSchema.optional()
    });
    correctAttendanceRecordRequestSchema = z.object({
      status: attendanceStatusSchema,
      reason: reasonSchema,
      expectedVersion: z.number().int().min(0).optional()
    });
    cancelAttendanceSessionRequestSchema = z.object({
      reason: reasonSchema
    });
    attendanceSessionHistoryEntrySchema = z.object({
      id: objectIdSchema,
      action: z.enum([
        "session_created",
        "roster_saved",
        "roster_submitted",
        "record_corrected",
        "session_cancelled",
        "session_reopened"
      ]),
      actor: userRefSchema.nullable(),
      at: instantSchema,
      reason: z.string().nullable(),
      changes: z.array(
        z.object({
          studentUserId: objectIdSchema.nullable(),
          studentName: z.string().nullable(),
          from: z.string().nullable(),
          to: z.string().nullable()
        })
      ).max(50),
      requestId: z.string().nullable()
    });
    listAttendanceSessionsQuerySchema = listQuerySchema.extend({
      sortBy: z.enum(["date", "createdAt", "updatedAt"]).default("date"),
      courseOfferingId: objectIdSchema.optional(),
      termId: objectIdSchema.optional(),
      sectionId: objectIdSchema.optional(),
      facultyUserId: objectIdSchema.optional(),
      from: calendarDateSchema.optional(),
      to: calendarDateSchema.optional(),
      status: sessionStatusSchema.optional(),
      submissionState: sessionSubmissionStateSchema.optional(),
      mine: booleanQueryParamSchema.default(false)
    });
    attendanceStandingSchema = z.enum(["sufficient", "warning", "short", "no_data"]);
    attendanceRecoverySchema = z.object({
      classesNeededToRecover: z.number().int().min(0).nullable(),
      isRecoverable: z.boolean(),
      classesCanStillMiss: z.number().int().min(0).nullable(),
      marginPercentagePoints: z.number()
    });
    subjectAttendanceSummarySchema = z.object({
      offering: z.object({
        id: objectIdSchema,
        courseCode: z.string(),
        courseTitle: z.string(),
        credits: z.number(),
        sectionName: z.string(),
        termName: z.string(),
        instructors: z.array(z.string())
      }),
      counts: z.object({
        conducted: z.number().int().min(0),
        present: z.number().int().min(0),
        absent: z.number().int().min(0),
        late: z.number().int().min(0),
        excused: z.number().int().min(0),
        cancelled: z.number().int().min(0),
        missed: z.number().int().min(0),
        attended: z.number().int().min(0)
      }),
      percentage: z.number().min(0).max(100).nullable(),
      requiredPercentage: z.number().min(0).max(100),
      standing: attendanceStandingSchema,
      recovery: attendanceRecoverySchema
    });
    attendanceSummarySchema = z.object({
      student: z.object({
        id: objectIdSchema,
        enrollmentNumber: z.string(),
        fullName: z.string()
      }),
      term: namedRefOptionalSchema,
      overall: subjectAttendanceSummarySchema.shape.counts.extend({
        percentage: z.number().min(0).max(100).nullable(),
        requiredPercentage: z.number().min(0).max(100),
        standing: attendanceStandingSchema,
        recovery: attendanceRecoverySchema
      }).nullable(),
      subjects: z.array(subjectAttendanceSummarySchema),
      shortfallSubjects: z.array(subjectAttendanceSummarySchema),
      policy: attendancePolicySchema,
      generatedAt: instantSchema,
      cached: z.boolean()
    });
    attendanceHistoryEntrySchema = z.object({
      id: objectIdSchema,
      sessionId: objectIdSchema,
      date: calendarDateSchema,
      slot: z.string(),
      startTime: z.string().nullable(),
      sessionStatus: sessionStatusSchema,
      topic: z.string().nullable(),
      offering: z.object({
        id: objectIdSchema,
        courseCode: z.string(),
        courseTitle: z.string()
      }),
      status: attendanceStatusSchema.nullable(),
      corrected: z.boolean(),
      correctionReason: z.string().nullable(),
      markedAt: instantSchema.nullable()
    });
    attendanceHistoryQuerySchema = listQuerySchema.extend({
      sortBy: z.enum(["date", "createdAt"]).default("date"),
      courseOfferingId: objectIdSchema.optional(),
      termId: objectIdSchema.optional(),
      from: calendarDateSchema.optional(),
      to: calendarDateSchema.optional(),
      status: attendanceStatusSchema.optional(),
      includeCancelled: booleanQueryParamSchema.default(true)
    });
    subjectAttendanceDetailSchema = z.object({
      summary: subjectAttendanceSummarySchema,
      policy: attendancePolicySchema,
      recentSessions: z.array(attendanceHistoryEntrySchema)
    });
    assessmentResultsSummarySchema = z.object({
      total: z.number().int().min(0),
      graded: z.number().int().min(0),
      absent: z.number().int().min(0),
      notSubmitted: z.number().int().min(0),
      notGraded: z.number().int().min(0),
      average: z.number().nullable(),
      highest: z.number().nullable(),
      lowest: z.number().nullable(),
      completionPercentage: z.number().min(0).max(100).nullable()
    });
    assessmentDefinitionDtoSchema = z.object({
      id: objectIdSchema,
      offering: z.object({
        id: objectIdSchema,
        courseCode: z.string(),
        courseTitle: z.string(),
        sectionName: z.string(),
        termName: z.string()
      }),
      componentKey: z.string().nullable(),
      type: assessmentTypeSchema,
      title: z.string(),
      sequence: z.number().int().min(1).max(50),
      maxMarks: z.number().positive(),
      weightagePercent: z.number().min(0).max(100).nullable(),
      assessmentDate: calendarDateSchema.nullable(),
      state: assessmentStateSchema,
      instructions: z.string().nullable(),
      publishedAt: instantSchema.nullable(),
      publishedBy: userRefSchema.nullable(),
      createdBy: userRefSchema.nullable(),
      resultsSummary: assessmentResultsSummarySchema.nullable(),
      countsTowardsInternalTotal: z.boolean(),
      createdAt: instantSchema,
      updatedAt: instantSchema
    });
    createAssessmentRequestSchema = z.object({
      courseOfferingId: objectIdSchema,
      componentKey: z.string().trim().max(40).optional(),
      type: assessmentTypeSchema,
      title: z.string().trim().min(2).max(140),
      sequence: z.coerce.number().int().min(1).max(50).default(1),
      maxMarks: z.coerce.number().positive().max(1e3),
      weightagePercent: z.coerce.number().min(0).max(100).nullable().optional(),
      assessmentDate: calendarDateSchema.optional(),
      instructions: z.string().trim().max(2e3).optional()
    });
    updateAssessmentRequestSchema = z.object({
      title: z.string().trim().min(2).max(140).optional(),
      maxMarks: z.coerce.number().positive().max(1e3).optional(),
      weightagePercent: z.coerce.number().min(0).max(100).nullable().optional(),
      assessmentDate: calendarDateSchema.nullable().optional(),
      instructions: z.string().trim().max(2e3).nullable().optional()
    }).refine((value) => Object.keys(value).length > 0, { message: "No changes supplied" });
    assessmentResultDtoSchema = z.object({
      id: objectIdSchema,
      assessmentId: objectIdSchema,
      student: z.object({
        id: objectIdSchema,
        enrollmentNumber: z.string(),
        fullName: z.string()
      }),
      status: resultStatusSchema,
      marks: z.number().min(0).nullable(),
      outOf: z.number().positive(),
      percentage: z.number().min(0).max(100).nullable(),
      countsTowardsTotal: z.boolean(),
      gradedAt: instantSchema.nullable(),
      gradedBy: userRefSchema.nullable(),
      publishedAt: instantSchema.nullable(),
      revisionCount: z.number().int().min(0),
      lastCorrectionReason: z.string().nullable(),
      version: z.number().int().min(0)
    }).superRefine((value, ctx) => {
      if (value.status === "graded" && value.marks === null) {
        ctx.addIssue({ code: "custom", path: ["marks"], message: "A graded result needs a mark" });
      }
      if (value.status !== "graded" && value.marks !== null) {
        ctx.addIssue({
          code: "custom",
          path: ["marks"],
          message: "Only graded results carry a mark"
        });
      }
      if (value.marks !== null && value.marks > value.outOf) {
        ctx.addIssue({ code: "custom", path: ["marks"], message: "Mark exceeds the maximum" });
      }
    });
    marksGridRowSchema = z.object({
      studentUserId: objectIdSchema,
      enrolmentId: objectIdSchema,
      enrollmentNumber: z.string(),
      fullName: z.string(),
      rollNumber: z.string().nullable(),
      resultId: objectIdSchema.nullable(),
      status: resultStatusSchema.nullable(),
      marks: z.number().min(0).nullable(),
      version: z.number().int().min(0).nullable(),
      isPublished: z.boolean(),
      revisionCount: z.number().int().min(0)
    });
    marksGridSchema = z.object({
      assessment: assessmentDefinitionDtoSchema,
      rows: z.array(marksGridRowSchema),
      summary: assessmentResultsSummarySchema,
      scheme: assessmentSchemeSchema.nullable(),
      generatedAt: instantSchema
    });
    markEntrySchema = z.object({
      studentUserId: objectIdSchema,
      status: resultStatusSchema,
      marks: z.number().min(0).max(1e3).nullable().default(null),
      expectedVersion: z.number().int().min(0).optional()
    }).superRefine((value, ctx) => {
      if (value.status === "graded" && value.marks === null) {
        ctx.addIssue({ code: "custom", path: ["marks"], message: "Enter a mark or mark as absent" });
      }
      if (value.status !== "graded" && value.marks !== null) {
        ctx.addIssue({
          code: "custom",
          path: ["marks"],
          message: "Remove the mark or set the status to graded"
        });
      }
    });
    saveAssessmentResultsRequestSchema = z.object({
      mode: z.enum(["draft", "submit"]),
      records: z.array(markEntrySchema).min(1, "Enter at least one mark").max(2e3),
      expectedDefinitionVersion: z.string().max(64).optional()
    });
    saveAssessmentResultsResponseSchema = z.object({
      saved: z.number().int().min(0),
      unchanged: z.number().int().min(0),
      rejected: z.array(
        z.object({
          studentUserId: objectIdSchema,
          message: z.string(),
          code: z.string()
        })
      ),
      summary: assessmentResultsSummarySchema,
      invalidatedCaches: z.number().int().min(0)
    });
    publishAssessmentRequestSchema = z.object({
      acknowledgeIncomplete: z.boolean().default(false),
      note: z.string().trim().max(500).optional()
    });
    publishAssessmentResponseSchema = z.object({
      assessment: assessmentDefinitionDtoSchema,
      publishedResults: z.number().int().min(0),
      notifiedStudents: z.number().int().min(0),
      incompleteRows: z.number().int().min(0)
    });
    unpublishAssessmentRequestSchema = z.object({
      reason: reasonSchema
    });
    correctAssessmentResultRequestSchema = z.object({
      status: resultStatusSchema,
      marks: z.number().min(0).max(1e3).nullable().default(null),
      reason: reasonSchema,
      expectedVersion: z.number().int().min(0).optional()
    });
    assessmentRevisionDtoSchema = z.object({
      id: objectIdSchema,
      resultId: objectIdSchema,
      student: z.object({ id: objectIdSchema, fullName: z.string() }),
      previousStatus: resultStatusSchema.nullable(),
      previousMarks: z.number().nullable(),
      newStatus: resultStatusSchema,
      newMarks: z.number().nullable(),
      reason: z.string().nullable(),
      changedBy: userRefSchema.nullable(),
      changedAt: instantSchema,
      wasPublished: z.boolean()
    });
    studentAssessmentResultSchema = z.object({
      assessmentId: objectIdSchema,
      componentKey: z.string().nullable(),
      type: assessmentTypeSchema,
      title: z.string(),
      sequence: z.number().int().min(1),
      maxMarks: z.number().positive(),
      weightagePercent: z.number().nullable(),
      assessmentDate: calendarDateSchema.nullable(),
      status: resultStatusSchema,
      marks: z.number().min(0).nullable(),
      percentage: z.number().min(0).max(100).nullable(),
      publishedAt: instantSchema
    });
    studentComponentViewSchema = z.object({
      componentKey: z.string(),
      label: z.string(),
      type: assessmentTypeSchema,
      weightagePercent: z.number(),
      assessments: z.array(studentAssessmentResultSchema),
      requiredCount: z.number().int().min(1),
      countedCount: z.number().int().min(0),
      achieved: z.number().min(0).nullable(),
      maximum: z.number().min(0),
      achievedPercent: z.number().min(0).max(100).nullable(),
      isComplete: z.boolean(),
      notes: z.array(z.string())
    });
    internalTotalSchema = z.object({
      achieved: z.number().min(0).nullable(),
      maximum: z.number().min(0),
      percentage: z.number().min(0).max(100).nullable(),
      isComplete: z.boolean(),
      componentsPublished: z.number().int().min(0),
      componentsTotal: z.number().int().min(0),
      rounding: z.enum(["none", "half_up", "floor"]),
      notes: z.array(z.string())
    });
    studentOfferingAssessmentsSchema = z.object({
      offering: z.object({
        id: objectIdSchema,
        courseCode: z.string(),
        courseTitle: z.string(),
        credits: z.number(),
        sectionName: z.string(),
        termName: z.string(),
        instructors: z.array(z.string())
      }),
      scheme: assessmentSchemeSchema,
      components: z.array(studentComponentViewSchema),
      internalTotal: internalTotalSchema.nullable(),
      generatedAt: instantSchema
    });
    studentAssessmentsResponseSchema = z.object({
      student: z.object({
        id: objectIdSchema,
        enrollmentNumber: z.string(),
        fullName: z.string()
      }),
      term: namedRefOptionalSchema,
      offerings: z.array(studentOfferingAssessmentsSchema),
      recentResults: z.array(
        studentAssessmentResultSchema.extend({
          courseCode: z.string(),
          courseTitle: z.string(),
          offeringId: objectIdSchema
        })
      ),
      generatedAt: instantSchema,
      cached: z.boolean()
    });
    ASSESSMENT_SORT_FIELDS = [
      "assessmentDate",
      "createdAt",
      "updatedAt",
      "title",
      "sequence"
    ];
    listAssessmentsQuerySchema = listQuerySchema.extend({
      sortBy: z.enum(ASSESSMENT_SORT_FIELDS).default("assessmentDate"),
      courseOfferingId: objectIdSchema.optional(),
      termId: objectIdSchema.optional(),
      type: assessmentTypeSchema.optional(),
      state: assessmentStateSchema.optional(),
      mine: booleanQueryParamSchema.default(false),
      incompleteOnly: booleanQueryParamSchema.default(false)
    });
    listAssessmentRevisionsQuerySchema = listQuerySchema;
    studentAssessmentsQuerySchema = z.object({
      termId: objectIdSchema.optional(),
      courseOfferingId: objectIdSchema.optional()
    });
    announcementDtoSchema = z.object({
      id: objectIdSchema,
      title: z.string(),
      body: z.string(),
      audience: announcementAudienceSchema,
      scopeType: announcementScopeTypeSchema,
      scope: namedRefOptionalSchema,
      priority: announcementPrioritySchema,
      state: announcementStateSchema,
      pinned: z.boolean(),
      publishedAt: instantSchema.nullable(),
      expiresAt: instantSchema.nullable(),
      isExpired: z.boolean(),
      createdBy: userRefSchema.nullable(),
      publishedBy: userRefSchema.nullable(),
      read: z.boolean().nullable(),
      attachmentUrl: z.string().nullable(),
      createdAt: instantSchema,
      updatedAt: instantSchema
    });
    createAnnouncementRequestSchema = z.object({
      title: z.string().trim().min(4).max(180),
      body: z.string().trim().min(10).max(2e4),
      audience: announcementAudienceSchema.default("institution"),
      scopeType: announcementScopeTypeSchema.default("none"),
      scopeId: objectIdSchema.nullable().default(null),
      priority: announcementPrioritySchema.default("normal"),
      pinned: z.boolean().default(false),
      expiresAt: instantSchema.nullable().optional(),
      publish: z.boolean().default(false),
      attachmentUrl: z.string().url().max(2048).nullable().optional()
    }).superRefine((value, ctx) => {
      if (value.scopeType !== "none" && !value.scopeId) {
        ctx.addIssue({ code: "custom", path: ["scopeId"], message: "Select the target record" });
      }
      if (value.scopeType === "none" && value.scopeId) {
        ctx.addIssue({ code: "custom", path: ["scopeId"], message: "Remove the target record" });
      }
    });
    updateAnnouncementRequestSchema = z.object({
      title: z.string().trim().min(4).max(180).optional(),
      body: z.string().trim().min(10).max(2e4).optional(),
      audience: announcementAudienceSchema.optional(),
      scopeType: announcementScopeTypeSchema.optional(),
      scopeId: objectIdSchema.nullable().optional(),
      priority: announcementPrioritySchema.optional(),
      pinned: z.boolean().optional(),
      expiresAt: instantSchema.nullable().optional(),
      attachmentUrl: z.string().url().max(2048).nullable().optional()
    }).refine((value) => Object.keys(value).length > 0, { message: "No changes supplied" });
    listAnnouncementsQuerySchema = listQuerySchema.extend({
      sortBy: z.enum(["publishedAt", "createdAt", "priority"]).default("publishedAt"),
      audience: announcementAudienceSchema.optional(),
      state: announcementStateSchema.optional(),
      scopeType: announcementScopeTypeSchema.optional(),
      scopeId: objectIdSchema.optional(),
      pinnedFirst: booleanQueryParamSchema.default(true),
      includeExpired: booleanQueryParamSchema.default(false)
    });
    markAnnouncementReadRequestSchema = z.object({
      announcementIds: z.array(objectIdSchema).min(1).max(200)
    });
    notificationDtoSchema = z.object({
      id: objectIdSchema,
      type: notificationTypeSchema,
      priority: notificationPrioritySchema,
      title: z.string(),
      body: z.string(),
      link: z.string().nullable(),
      read: z.boolean(),
      readAt: instantSchema.nullable(),
      refType: z.string().nullable(),
      refId: objectIdSchema.nullable(),
      createdAt: instantSchema
    });
    notificationUnreadCountSchema = z.object({
      unread: z.number().int().min(0),
      byType: z.record(notificationTypeSchema, z.number().int().min(0)).optional()
    });
    listNotificationsQuerySchema = listQuerySchema.extend({
      sortBy: z.enum(["createdAt", "priority"]).default("createdAt"),
      unreadOnly: booleanQueryParamSchema.default(false),
      type: notificationTypeSchema.optional()
    });
    markNotificationsReadRequestSchema = z.object({
      notificationIds: z.array(objectIdSchema).min(1).max(500).optional()
    });
    markNotificationsReadResponseSchema = z.object({
      updated: z.number().int().min(0),
      unread: z.number().int().min(0)
    });
    notificationIntentSchema = z.object({
      userIds: z.array(objectIdSchema).min(1).max(5e3),
      type: notificationTypeSchema,
      priority: notificationPrioritySchema.default("normal"),
      title: z.string().trim().min(1).max(180),
      body: z.string().trim().min(1).max(2e3),
      link: z.string().max(512).nullable().default(null),
      refType: z.string().max(64).nullable().default(null),
      refId: objectIdSchema.nullable().default(null),
      dedupeKey: z.string().max(200).nullable().default(null)
    });
    BROADCAST_AUDIENCES = ["students", "faculty", "everyone"];
    broadcastAudienceSchema = z.enum(BROADCAST_AUDIENCES);
    broadcastTargetSchema = z.object({
      audience: broadcastAudienceSchema.default("students"),
      departmentId: objectIdSchema.nullable().default(null),
      programmeId: objectIdSchema.nullable().default(null),
      batchId: objectIdSchema.nullable().default(null),
      sectionId: objectIdSchema.nullable().default(null),
      termId: objectIdSchema.nullable().default(null)
    }).refine(
      (value) => [value.departmentId, value.programmeId, value.batchId, value.sectionId].some(
        (candidate) => candidate !== null
      ),
      {
        message: "Choose at least one group \u2014 a broadcast must not reach the whole institution by accident",
        path: ["departmentId"]
      }
    );
    broadcastNotificationRequestSchema = z.object({
      target: broadcastTargetSchema,
      title: z.string().trim().min(3).max(180),
      body: z.string().trim().min(3).max(2e3),
      priority: notificationPrioritySchema.default("normal"),
      link: z.string().trim().max(512).nullable().default(null)
    });
    broadcastNotificationResponseSchema = z.object({
      recipients: z.number().int().min(0),
      delivered: z.number().int().min(0),
      queued: z.boolean()
    });
    broadcastPreviewSchema = z.object({
      students: z.number().int().min(0),
      faculty: z.number().int().min(0),
      total: z.number().int().min(0)
    });
    correctionProposedValueSchema = z.object({
      status: z.string().min(1).max(40),
      marks: z.number().min(0).nullable().default(null)
    });
    correctionRequestDtoSchema = z.object({
      id: objectIdSchema,
      resourceType: correctionResourceTypeSchema,
      resourceId: objectIdSchema,
      context: z.object({
        studentName: z.string().nullable(),
        enrollmentNumber: z.string().nullable(),
        courseCode: z.string().nullable(),
        courseTitle: z.string().nullable(),
        sessionDate: z.string().nullable(),
        assessmentTitle: z.string().nullable(),
        currentStatus: z.string().nullable(),
        currentMarks: z.number().nullable(),
        maxMarks: z.number().nullable()
      }),
      proposedValue: correctionProposedValueSchema,
      reason: z.string(),
      status: correctionStatusSchema,
      requestedBy: userRefSchema.nullable(),
      requestedAt: instantSchema,
      reviewedBy: userRefSchema.nullable(),
      reviewedAt: instantSchema.nullable(),
      reviewNote: z.string().nullable(),
      appliedAt: instantSchema.nullable(),
      createdAt: instantSchema,
      updatedAt: instantSchema
    });
    createCorrectionRequestSchema = z.object({
      resourceType: correctionResourceTypeSchema,
      resourceId: objectIdSchema,
      proposedValue: correctionProposedValueSchema,
      reason: reasonSchema
    });
    reviewCorrectionRequestSchema = z.object({
      decision: z.enum(["approve", "reject"]),
      reviewNote: z.string().trim().min(3).max(1e3),
      applyImmediately: z.boolean().default(true)
    });
    withdrawCorrectionRequestSchema = z.object({
      reason: z.string().trim().min(3).max(300)
    });
    listCorrectionRequestsQuerySchema = listQuerySchema.extend({
      sortBy: z.enum(["requestedAt", "reviewedAt", "status"]).default("requestedAt"),
      status: correctionStatusSchema.optional(),
      resourceType: correctionResourceTypeSchema.optional(),
      requestedByUserId: objectIdSchema.optional(),
      pendingOnly: booleanQueryParamSchema.default(false),
      mine: booleanQueryParamSchema.default(false)
    });
    AUDIT_ACTIONS = [
      "auth.login_succeeded",
      "auth.login_failed",
      "auth.logout",
      "auth.session_revoked",
      "auth.password_changed",
      "auth.password_reset_requested",
      "auth.password_reset_completed",
      "user.created",
      "user.updated",
      "user.status_changed",
      "user.permissions_changed",
      "user.password_reset_by_admin",
      "academic_structure.created",
      "academic_structure.updated",
      "academic_structure.archived",
      "timetable.created",
      "timetable.updated",
      "timetable.archived",
      "timetable.occurrence_cancelled",
      "timetable.occurrence_rescheduled",
      "timetable.calendar_changed",
      "monitoring.pass_executed",
      "course.created",
      "course.updated",
      "course.archived",
      "offering.created",
      "offering.updated",
      "offering.archived",
      "faculty_assignment.created",
      "faculty_assignment.ended",
      "enrolment.created",
      "enrolment.dropped",
      "attendance.session_created",
      "attendance.roster_drafted",
      "attendance.roster_submitted",
      "attendance.record_corrected",
      "attendance.session_cancelled",
      "attendance.session_reopened",
      "assessment.created",
      "assessment.updated",
      "assessment.archived",
      "assessment.results_saved",
      "assessment.published",
      "assessment.unpublished",
      "assessment.result_corrected",
      "announcement.created",
      "announcement.updated",
      "announcement.published",
      "announcement.archived",
      "correction.requested",
      "correction.approved",
      "correction.rejected",
      "correction.withdrawn",
      "settings.updated",
      "permissions.role_updated",
      "import.previewed",
      "import.committed",
      "import.failed",
      "job.retried",
      "job.cancelled",
      "data.exported"
    ];
    auditActionSchema = z.enum(AUDIT_ACTIONS);
    AUDIT_ACTION_LABELS = {
      "timetable.created": "Class added to the timetable",
      "timetable.updated": "Class timetable changed",
      "timetable.archived": "Class removed from the timetable",
      "timetable.occurrence_cancelled": "Class cancelled",
      "timetable.occurrence_rescheduled": "Class rescheduled",
      "timetable.calendar_changed": "Academic calendar changed",
      "monitoring.pass_executed": "Attendance monitoring executed",
      "auth.login_succeeded": "Signed in",
      "auth.login_failed": "Failed sign-in",
      "auth.logout": "Signed out",
      "auth.session_revoked": "Sessions revoked",
      "auth.password_changed": "Password changed",
      "auth.password_reset_requested": "Password reset requested",
      "auth.password_reset_completed": "Password reset completed",
      "user.created": "Account created",
      "user.updated": "Account updated",
      "user.status_changed": "Account status changed",
      "user.permissions_changed": "Account permissions changed",
      "user.password_reset_by_admin": "Password reset by administrator",
      "academic_structure.created": "Academic record created",
      "academic_structure.updated": "Academic record updated",
      "academic_structure.archived": "Academic record archived",
      "course.created": "Course created",
      "course.updated": "Course updated",
      "course.archived": "Course archived",
      "offering.created": "Course offering created",
      "offering.updated": "Course offering updated",
      "offering.archived": "Course offering archived",
      "faculty_assignment.created": "Faculty assigned",
      "faculty_assignment.ended": "Faculty assignment ended",
      "enrolment.created": "Students enrolled",
      "enrolment.dropped": "Enrolment dropped",
      "attendance.session_created": "Attendance session created",
      "attendance.roster_drafted": "Attendance draft saved",
      "attendance.roster_submitted": "Attendance submitted",
      "attendance.record_corrected": "Attendance corrected",
      "attendance.session_cancelled": "Class cancelled",
      "attendance.session_reopened": "Attendance session reopened",
      "assessment.created": "Assessment created",
      "assessment.updated": "Assessment updated",
      "assessment.archived": "Assessment archived",
      "assessment.results_saved": "Marks saved",
      "assessment.published": "Results published",
      "assessment.unpublished": "Publication withdrawn",
      "assessment.result_corrected": "Mark corrected",
      "announcement.created": "Announcement created",
      "announcement.updated": "Announcement updated",
      "announcement.published": "Announcement published",
      "announcement.archived": "Announcement archived",
      "correction.requested": "Correction requested",
      "correction.approved": "Correction approved",
      "correction.rejected": "Correction rejected",
      "correction.withdrawn": "Correction withdrawn",
      "settings.updated": "Institutional settings updated",
      "permissions.role_updated": "Role permissions updated",
      "import.previewed": "Import validated",
      "import.committed": "Import committed",
      "import.failed": "Import failed",
      "job.retried": "Job retried",
      "job.cancelled": "Job cancelled",
      "data.exported": "Data exported"
    };
    auditChangeSchema = z.object({
      field: z.string(),
      before: z.unknown(),
      after: z.unknown()
    });
    auditLogDtoSchema = z.object({
      id: objectIdSchema,
      action: auditActionSchema,
      actionLabel: z.string(),
      actor: userRefSchema.nullable(),
      actorRole: z.string().nullable(),
      resourceType: z.string(),
      resourceId: objectIdSchema.nullable(),
      resourceLabel: z.string().nullable(),
      changes: z.array(auditChangeSchema),
      reason: z.string().nullable(),
      requestId: z.string().nullable(),
      ipAddress: z.string().nullable(),
      userAgent: z.string().nullable(),
      at: instantSchema
    });
    listAuditLogsQuerySchema = listQuerySchema.extend({
      sortBy: z.enum(["at"]).default("at"),
      action: auditActionSchema.optional(),
      actorUserId: objectIdSchema.optional(),
      resourceType: z.string().max(64).optional(),
      resourceId: objectIdSchema.optional(),
      from: calendarDateSchema.optional(),
      to: calendarDateSchema.optional(),
      requestId: z.string().max(64).optional()
    });
    studentDashboardSubjectSchema = z.object({
      offeringId: objectIdSchema,
      courseCode: z.string(),
      courseTitle: z.string(),
      credits: z.number(),
      instructors: z.array(z.string()),
      conducted: z.number().int().min(0),
      attended: z.number().int().min(0),
      percentage: z.number().min(0).max(100).nullable(),
      requiredPercentage: z.number().min(0).max(100),
      standing: attendanceStandingSchema,
      classesNeededToRecover: z.number().int().min(0).nullable(),
      internalTotal: z.number().min(0).nullable(),
      internalMaximum: z.number().min(0).nullable(),
      internalComplete: z.boolean()
    });
    studentDashboardSchema = z.object({
      student: z.object({
        id: objectIdSchema,
        fullName: z.string(),
        enrollmentNumber: z.string(),
        photoUrl: z.string().nullable()
      }),
      context: z.object({
        programme: namedRefOptionalSchema,
        batch: namedRefOptionalSchema,
        section: namedRefOptionalSchema,
        department: namedRefOptionalSchema,
        term: namedRefOptionalSchema,
        termPeriod: z.object({ startDate: calendarDateSchema, endDate: calendarDateSchema }).nullable()
      }),
      attendance: z.object({
        conducted: z.number().int().min(0),
        present: z.number().int().min(0),
        absent: z.number().int().min(0),
        late: z.number().int().min(0),
        excused: z.number().int().min(0),
        attended: z.number().int().min(0),
        missed: z.number().int().min(0),
        percentage: z.number().min(0).max(100).nullable(),
        requiredPercentage: z.number().min(0).max(100),
        standing: attendanceStandingSchema,
        recovery: attendanceRecoverySchema
      }).nullable(),
      subjects: z.array(studentDashboardSubjectSchema),
      shortfallSubjects: z.array(studentDashboardSubjectSchema),
      recentResults: z.array(
        studentAssessmentResultSchema.extend({
          courseCode: z.string(),
          courseTitle: z.string(),
          offeringId: objectIdSchema
        })
      ),
      announcements: z.array(announcementDtoSchema),
      notifications: z.object({
        unread: z.number().int().min(0)
      }),
      policy: attendancePolicySchema,
      generatedAt: instantSchema,
      cached: z.boolean()
    });
    facultyAssignmentCardSchema = z.object({
      offeringId: objectIdSchema,
      courseCode: z.string(),
      courseTitle: z.string(),
      sectionName: z.string(),
      batchId: objectIdSchema.nullable(),
      batchName: z.string(),
      termName: z.string(),
      role: z.string(),
      credits: z.number(),
      enrolledStudents: z.number().int().min(0),
      attendance: z.object({
        sessionsHeld: z.number().int().min(0),
        draftSessions: z.number().int().min(0),
        lastSessionDate: calendarDateSchema.nullable(),
        pendingSessionIds: z.array(objectIdSchema)
      }),
      assessments: z.object({
        total: z.number().int().min(0),
        draft: z.number().int().min(0),
        published: z.number().int().min(0),
        incomplete: z.number().int().min(0)
      }),
      classAttendancePercentage: z.number().min(0).max(100).nullable(),
      studentsBelowThreshold: z.number().int().min(0)
    });
    facultyActivityEntrySchema = z.object({
      id: z.string(),
      kind: z.enum(["attendance_submitted", "attendance_drafted", "marks_saved", "published"]),
      description: z.string(),
      offeringId: objectIdSchema.nullable(),
      courseCode: z.string().nullable(),
      at: instantSchema
    });
    facultyDashboardSchema = z.object({
      faculty: z.object({
        id: objectIdSchema,
        fullName: z.string(),
        employeeCode: z.string(),
        photoUrl: z.string().nullable()
      }),
      context: z.object({
        department: namedRefOptionalSchema,
        term: namedRefOptionalSchema
      }),
      assignments: z.array(facultyAssignmentCardSchema),
      totals: z.object({
        activeOfferings: z.number().int().min(0),
        distinctSections: z.number().int().min(0),
        enrolledStudents: z.number().int().min(0),
        pendingAttendanceSessions: z.number().int().min(0),
        draftAssessments: z.number().int().min(0),
        incompleteAssessments: z.number().int().min(0),
        studentsBelowThreshold: z.number().int().min(0)
      }),
      pendingAttendance: z.array(
        z.object({
          sessionId: objectIdSchema,
          offeringId: objectIdSchema,
          courseCode: z.string(),
          sectionName: z.string(),
          date: calendarDateSchema,
          slot: z.string()
        })
      ),
      draftAssessments: z.array(
        z.object({
          assessmentId: objectIdSchema,
          offeringId: objectIdSchema,
          courseCode: z.string(),
          title: z.string(),
          type: z.string(),
          ungradedCount: z.number().int().min(0),
          updatedAt: instantSchema
        })
      ),
      recentActivity: z.array(facultyActivityEntrySchema),
      announcements: z.array(announcementDtoSchema),
      notifications: z.object({ unread: z.number().int().min(0) }),
      generatedAt: instantSchema,
      cached: z.boolean()
    });
    adminDashboardSchema = z.object({
      counts: z.object({
        students: z.number().int().min(0),
        faculty: z.number().int().min(0),
        departments: z.number().int().min(0),
        programmes: z.number().int().min(0),
        sections: z.number().int().min(0),
        activeOfferings: z.number().int().min(0),
        courses: z.number().int().min(0)
      }),
      term: namedRefOptionalSchema,
      workflow: z.object({
        pendingCorrectionRequests: z.number().int().min(0),
        draftAssessments: z.number().int().min(0),
        unsubmittedAttendanceSessions: z.number().int().min(0),
        failingJobs: z.number().int().min(0)
      }),
      attendance: z.object({
        institutionPercentage: z.number().min(0).max(100).nullable(),
        studentsBelowThreshold: z.number().int().min(0),
        subjectsBelowThreshold: z.number().int().min(0)
      }),
      recentAudit: z.array(
        z.object({
          id: z.string(),
          action: z.string(),
          actionLabel: z.string(),
          actorName: z.string().nullable(),
          at: instantSchema,
          resourceType: z.string()
        })
      ),
      generatedAt: instantSchema,
      cached: z.boolean()
    });
    attendanceDistributionSchema = z.object({
      status: attendanceStatusSchema,
      count: z.number().int().min(0),
      percentage: z.number().min(0).max(100)
    });
    attendanceDistributionEntrySchema = z.object({
      status: attendanceStatusSchema,
      count: z.number().int().min(0),
      percentage: z.number().min(0).max(100)
    });
    courseAttendanceReportSchema = z.object({
      offering: z.object({
        id: objectIdSchema,
        courseCode: z.string(),
        courseTitle: z.string(),
        sectionName: z.string(),
        termName: z.string(),
        credits: z.number(),
        instructors: z.array(z.string())
      }),
      policy: attendancePolicySchema,
      totals: z.object({
        sessionsHeld: z.number().int().min(0),
        sessionsCancelled: z.number().int().min(0),
        sessionsDraft: z.number().int().min(0),
        conducted: z.number().int().min(0),
        present: z.number().int().min(0),
        absent: z.number().int().min(0),
        late: z.number().int().min(0),
        excused: z.number().int().min(0),
        studentsEnrolled: z.number().int().min(0),
        classPercentage: z.number().min(0).max(100).nullable()
      }).nullable(),
      distribution: z.array(attendanceDistributionEntrySchema),
      students: z.array(
        z.object({
          studentUserId: objectIdSchema,
          enrollmentNumber: z.string(),
          fullName: z.string(),
          conducted: z.number().int().min(0),
          attended: z.number().int().min(0),
          present: z.number().int().min(0),
          absent: z.number().int().min(0),
          late: z.number().int().min(0),
          excused: z.number().int().min(0),
          percentage: z.number().min(0).max(100).nullable(),
          requiredPercentage: z.number().min(0).max(100),
          standing: z.enum(["sufficient", "warning", "short", "no_data"]),
          classesNeededToRecover: z.number().int().min(0).nullable()
        })
      ),
      belowThreshold: z.number().int().min(0),
      generatedAt: instantSchema
    });
    courseAssessmentReportSchema = z.object({
      offering: z.object({
        id: objectIdSchema,
        courseCode: z.string(),
        courseTitle: z.string(),
        sectionName: z.string(),
        termName: z.string()
      }),
      assessments: z.array(
        z.object({
          id: objectIdSchema,
          type: z.string(),
          title: z.string(),
          sequence: z.number().int(),
          maxMarks: z.number(),
          state: z.string(),
          assessmentDate: calendarDateSchema.nullable(),
          graded: z.number().int().min(0),
          absent: z.number().int().min(0),
          notSubmitted: z.number().int().min(0),
          notGraded: z.number().int().min(0),
          completionPercentage: z.number().min(0).max(100).nullable(),
          average: z.number().nullable(),
          highest: z.number().nullable(),
          lowest: z.number().nullable()
        })
      ),
      missingMarks: z.array(
        z.object({
          studentUserId: objectIdSchema,
          enrollmentNumber: z.string(),
          fullName: z.string(),
          outstanding: z.array(
            z.object({ assessmentId: objectIdSchema, title: z.string(), type: z.string() })
          )
        })
      ),
      internalTotals: z.array(
        z.object({
          studentUserId: objectIdSchema,
          enrollmentNumber: z.string(),
          fullName: z.string(),
          achieved: z.number().min(0).nullable(),
          maximum: z.number().min(0),
          percentage: z.number().min(0).max(100).nullable(),
          isComplete: z.boolean()
        })
      ),
      generatedAt: instantSchema
    });
    attendanceShortageReportSchema = z.object({
      scope: z.object({
        term: namedRefOptionalSchema,
        programme: namedRefOptionalSchema,
        section: namedRefOptionalSchema
      }),
      policy: attendancePolicySchema,
      rows: z.array(
        z.object({
          studentUserId: objectIdSchema,
          enrollmentNumber: z.string(),
          fullName: z.string(),
          programme: z.string().nullable(),
          section: z.string().nullable(),
          conducted: z.number().int().min(0),
          attended: z.number().int().min(0),
          percentage: z.number().min(0).max(100).nullable(),
          standing: z.enum(["sufficient", "warning", "short", "no_data"]),
          classesNeededToRecover: z.number().int().min(0).nullable(),
          subjectsBelowThreshold: z.number().int().min(0)
        })
      ),
      total: z.number().int().min(0),
      generatedAt: instantSchema
    });
    EXPORT_DATASETS = [
      "attendance_register",
      "attendance_summary",
      "assessment_marks",
      "internal_totals",
      "student_roster",
      "enrolment_list",
      "audit_log"
    ];
    exportDatasetSchema = z.enum(EXPORT_DATASETS);
    exportRequestSchema = z.object({
      dataset: exportDatasetSchema,
      termId: objectIdSchema.optional(),
      courseOfferingId: objectIdSchema.optional(),
      sectionId: objectIdSchema.optional(),
      programmeId: objectIdSchema.optional(),
      assessmentId: objectIdSchema.optional(),
      from: calendarDateSchema.optional(),
      to: calendarDateSchema.optional()
    });
    INLINE_EXPORT_ROW_LIMIT = 5e3;
    listReportsQuerySchema = listQuerySchema.extend({
      termId: objectIdSchema.optional(),
      programmeId: objectIdSchema.optional(),
      sectionId: objectIdSchema.optional(),
      courseOfferingId: objectIdSchema.optional(),
      belowThresholdOnly: booleanQueryParamSchema.default(false),
      minimumPercentage: z.coerce.number().min(0).max(100).optional()
    });
    IMPORT_COLUMN_SPECS = {
      students: [
        "fullName",
        "email",
        "enrollmentNumber",
        "programmeCode",
        "batchCode",
        "sectionCode",
        "admissionYear",
        "phone",
        "dateOfBirth",
        "guardianName",
        "guardianPhone"
      ],
      faculty: [
        "fullName",
        "email",
        "employeeCode",
        "departmentCode",
        "designation",
        "phone",
        "joiningDate"
      ],
      enrolments: ["enrollmentNumber", "courseCode", "termCode", "sectionCode"],
      faculty_assignments: ["employeeCode", "courseCode", "termCode", "sectionCode", "role"]
    };
    IMPORT_REQUIRED_COLUMNS = {
      students: [
        "fullName",
        "email",
        "enrollmentNumber",
        "programmeCode",
        "batchCode",
        "sectionCode",
        "admissionYear"
      ],
      faculty: ["fullName", "email", "employeeCode", "departmentCode"],
      enrolments: ["enrollmentNumber", "courseCode", "termCode", "sectionCode"],
      faculty_assignments: ["employeeCode", "courseCode", "termCode", "sectionCode"]
    };
    MAX_IMPORT_ROWS = 2e4;
    MAX_IMPORT_FILE_BYTES = 8 * 1024 * 1024;
    importRowErrorSchema = z.object({
      row: z.number().int().min(1),
      column: z.string().nullable(),
      code: z.enum([
        "missing_required",
        "invalid_format",
        "duplicate_in_file",
        "duplicate_existing",
        "unknown_reference",
        "ambiguous_reference",
        "out_of_range",
        "too_long"
      ]),
      message: z.string(),
      value: z.string().nullable()
    });
    importPreviewRowSchema = z.object({
      row: z.number().int().min(1),
      values: z.record(z.string(), z.string().nullable())
    });
    importPreviewSchema = z.object({
      importId: objectIdSchema,
      kind: importKindSchema,
      fileName: z.string(),
      fileSizeBytes: z.number().int().min(0),
      totalRows: z.number().int().min(0),
      validRows: z.number().int().min(0),
      errorRows: z.number().int().min(0),
      duplicateRows: z.number().int().min(0),
      detectedColumns: z.array(z.string()),
      missingColumns: z.array(z.string()),
      unknownColumns: z.array(z.string()),
      errors: z.array(importRowErrorSchema),
      sample: z.array(importPreviewRowSchema),
      createdAt: instantSchema,
      expiresAt: instantSchema,
      committable: z.boolean(),
      createdBy: userRefSchema.nullable()
    });
    importCommitRequestSchema = z.object({
      skipInvalidRows: z.boolean().default(false),
      generatePasswords: z.boolean().default(true),
      dryRun: z.boolean().default(false)
    });
    importSummarySchema = z.object({
      importId: objectIdSchema,
      kind: importKindSchema,
      status: z.enum(["previewed", "committing", "completed", "failed", "expired"]),
      jobId: objectIdSchema.nullable(),
      created: z.number().int().min(0),
      updated: z.number().int().min(0),
      skipped: z.number().int().min(0),
      failed: z.number().int().min(0),
      errorCount: z.number().int().min(0),
      generatedCredentials: z.array(
        z.object({
          identifier: z.string(),
          email: z.string().nullable(),
          temporaryPassword: z.string()
        })
      ).max(MAX_IMPORT_ROWS).optional(),
      startedAt: instantSchema.nullable(),
      finishedAt: instantSchema.nullable(),
      failureReason: z.string().nullable(),
      fileName: z.string(),
      totalRows: z.number().int().min(0),
      createdAt: instantSchema,
      createdBy: userRefSchema.nullable()
    });
    listImportsQuerySchema = listQuerySchema.extend({
      kind: importKindSchema.optional(),
      status: z.enum(["previewed", "committing", "completed", "failed", "expired"]).optional()
    });
    importJobStatusSchema = z.object({
      jobId: objectIdSchema,
      status: jobStatusSchema,
      progress: z.number().min(0).max(100),
      processedRows: z.number().int().min(0),
      totalRows: z.number().int().min(0)
    });
    jobDtoSchema = z.object({
      id: objectIdSchema,
      type: jobTypeSchema,
      status: jobStatusSchema,
      priority: z.number().int().min(0).max(100),
      progress: z.number().min(0).max(100),
      attempts: z.number().int().min(0),
      maxAttempts: z.number().int().min(1),
      runAt: instantSchema,
      startedAt: instantSchema.nullable(),
      finishedAt: instantSchema.nullable(),
      lastError: z.string().nullable(),
      failureCode: z.string().nullable(),
      createdBy: userRefSchema.nullable(),
      requestId: z.string().nullable(),
      payloadSummary: z.record(z.string(), z.unknown()),
      resultSummary: z.record(z.string(), z.unknown()).nullable(),
      createdAt: instantSchema,
      updatedAt: instantSchema
    });
    listJobsQuerySchema = listQuerySchema.extend({
      sortBy: z.enum(["createdAt", "runAt", "updatedAt", "priority"]).default("createdAt"),
      type: jobTypeSchema.optional(),
      status: jobStatusSchema.optional(),
      failedOnly: booleanQueryParamSchema.default(false)
    });
    retryJobRequestSchema = z.object({
      reason: z.string().trim().min(3).max(300),
      resetAttempts: z.boolean().default(false)
    });
    jobQueueHealthSchema = z.object({
      queued: z.number().int().min(0),
      running: z.number().int().min(0),
      failed: z.number().int().min(0),
      oldestQueuedAt: instantSchema.nullable(),
      transport: z.enum(["redis", "inline"]),
      workerLastSeenAt: instantSchema.nullable()
    });
    DAY_OF_WEEK_LABELS = {
      0: "Sunday",
      1: "Monday",
      2: "Tuesday",
      3: "Wednesday",
      4: "Thursday",
      5: "Friday",
      6: "Saturday"
    };
    MONITORING_STATUS_VALUES = [
      "upcoming",
      "in_progress",
      "awaiting_submission",
      "draft",
      "pending",
      "submitted",
      "cancelled",
      "rescheduled"
    ];
    monitoringStatusValueSchema = z.enum(MONITORING_STATUS_VALUES);
    monitoringClassRowSchema = z.object({
      occurrenceId: objectIdSchema,
      courseOfferingId: objectIdSchema,
      courseCode: z.string(),
      courseTitle: z.string(),
      sectionName: z.string(),
      date: z.string(),
      startTime: z.string(),
      endTime: z.string(),
      period: z.string(),
      room: z.string().nullable(),
      status: monitoringStatusValueSchema,
      state: z.enum(["scheduled", "cancelled", "rescheduled"]),
      attendanceSessionId: objectIdSchema.nullable(),
      actionHref: z.string().nullable(),
      actionLabel: z.string().nullable()
    });
    facultyMonitoringSchema = z.object({
      classes: z.array(monitoringClassRowSchema),
      counts: z.object({
        total: z.number().int().min(0),
        submitted: z.number().int().min(0),
        pending: z.number().int().min(0),
        drafts: z.number().int().min(0),
        upcoming: z.number().int().min(0),
        cancelled: z.number().int().min(0),
        awaitingSubmission: z.number().int().min(0)
      }),
      summary: z.string()
    });
    createTimetableEntryRequestSchema = z.object({
      courseOfferingId: objectIdSchema,
      dayOfWeek: z.number().int().min(0).max(6),
      startTime: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/),
      endTime: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/),
      period: z.string().trim().min(1).max(12),
      effectiveFrom: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
      effectiveTo: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
      room: z.string().trim().max(60).nullable().optional(),
      facultyUserId: objectIdSchema.nullable().optional()
    }).refine((value) => value.startTime < value.endTime, {
      message: "The end time must be later than the start time",
      path: ["endTime"]
    }).refine((value) => value.effectiveFrom <= value.effectiveTo, {
      message: "The end date must not precede the start date",
      path: ["effectiveTo"]
    });
    timetableEntryViewSchema = z.object({
      id: objectIdSchema,
      courseOfferingId: objectIdSchema,
      courseCode: z.string(),
      courseTitle: z.string(),
      sectionId: objectIdSchema,
      sectionName: z.string(),
      facultyUserId: objectIdSchema,
      facultyName: z.string(),
      dayOfWeek: z.number().int().min(0).max(6),
      startTime: z.string(),
      endTime: z.string(),
      period: z.string(),
      room: z.string().nullable(),
      effectiveFrom: z.string(),
      effectiveTo: z.string(),
      status: z.enum(["active", "archived"]),
      occurrenceCount: z.number().int().min(0)
    });
    cancelClassRequestSchema = z.object({
      reason: z.string().trim().min(3).max(500)
    });
    rescheduleClassRequestSchema = z.object({
      date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
      startTime: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/),
      endTime: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/),
      period: z.string().trim().min(1).max(12),
      reason: z.string().trim().min(3).max(500)
    });
    academicCalendarEntrySchema = z.object({
      id: objectIdSchema,
      date: z.string(),
      name: z.string(),
      kind: z.enum(["holiday", "non_working", "exam", "event"]),
      scope: z.enum(["institution", "department", "programme"]),
      scopeRefId: objectIdSchema.nullable(),
      suspendsClasses: z.boolean(),
      note: z.string().nullable()
    });
    upsertCalendarEntryRequestSchema = z.object({
      date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
      name: z.string().trim().min(2).max(160),
      kind: z.enum(["holiday", "non_working", "exam", "event"]),
      scope: z.enum(["institution", "department", "programme"]),
      scopeRefId: objectIdSchema.nullable().optional(),
      suspendsClasses: z.boolean(),
      note: z.string().trim().max(500).nullable().optional()
    });
    monitoringRunResultSchema = z.object({
      scanned: z.number().int().min(0),
      remindersSent: z.number().int().min(0),
      digestsSent: z.number().int().min(0),
      resolved: z.number().int().min(0),
      occurrencesGenerated: z.number().int().min(0),
      durationMs: z.number().int().min(0)
    });
    reminderStageValueSchema = z.enum(["first", "second", "daily"]);
  }
});

// src/infra/errors/app-error.ts
function validationError(message, issues) {
  return new AppError("VALIDATION_FAILED", message, { issues });
}
function notFound(resource, identifier) {
  return new AppError(
    "NOT_FOUND",
    identifier ? `${resource} ${identifier} was not found` : `${resource} was not found`
  );
}
function unauthenticated(message = "Sign in to continue") {
  return new AppError("UNAUTHENTICATED", message);
}
function sessionExpired(message = "Your session has expired. Sign in again.") {
  return new AppError("SESSION_EXPIRED", message);
}
function scopeDenied(message = "You do not have access to this record") {
  return new AppError("SCOPE_DENIED", message, { status: 403 });
}
function permissionDenied(permission) {
  return new AppError(
    "PERMISSION_DENIED",
    permission ? `Your role does not include the \u201C${permission}\u201D capability` : "You do not have permission to perform this action",
    { status: 403 }
  );
}
function conflict(message, details) {
  return new AppError("CONFLICT", message, { details });
}
function duplicateRecord(message, details) {
  return new AppError("DUPLICATE_RECORD", message, { details });
}
function academicRuleViolation(message, details) {
  return new AppError("ACADEMIC_RULE_VIOLATION", message, { details });
}
function recordLocked(message, details) {
  return new AppError("RECORD_LOCKED", message, { details });
}
function invalidStateTransition(message) {
  return new AppError("INVALID_STATE_TRANSITION", message);
}
function referentialIntegrity(message) {
  return new AppError("REFERENTIAL_INTEGRITY", message);
}
function rateLimited(retryAfterSeconds, message) {
  return new AppError(
    "RATE_LIMITED",
    "Too many requests. Try again shortly.",
    { details: { retryAfterSeconds } }
  );
}
function dependencyUnavailable(dependency, cause) {
  return new AppError(
    "DEPENDENCY_UNAVAILABLE",
    `The ${dependency} service is temporarily unavailable. Try again shortly.`,
    { cause }
  );
}
function payloadTooLarge(limitBytes) {
  return new AppError(
    "PAYLOAD_TOO_LARGE",
    `The request body exceeds the ${Math.round(limitBytes / 1024)} KB limit`
  );
}
function unsupportedMediaType(expected) {
  return new AppError("UNSUPPORTED_MEDIA_TYPE", `Expected ${expected}`);
}
var AppError;
var init_app_error = __esm({
  "src/infra/errors/app-error.ts"() {
    init_dist();
    AppError = class _AppError extends Error {
      name = "AppError";
      code;
      status;
      issues;
      details;
      cause;
      isOperational = true;
      constructor(code, message, options = {}) {
        super(message);
        this.code = code;
        this.status = options.status ?? API_ERROR_STATUS[code];
        this.issues = options.issues;
        this.details = options.details;
        this.cause = options.cause;
        Error.captureStackTrace?.(this, _AppError);
      }
      static isAppError(value) {
        return value instanceof _AppError;
      }
    };
  }
});

// src/infra/http/rate-limit.ts
function createRateLimiter(options) {
  const { store, fallback, prefix, logger: logger2, enabled } = options;
  const counters = {
    rateLimitDegradedTotal: 0,
    rateLimitBlockedTotal: 0,
    rateLimitAllowedTotal: 0
  };
  const counterKey = (rule, identifier) => `{${prefix}:rl}:${rule.name}:${sha256Hex(identifier).slice(0, 32)}`;
  async function consumeOn(target, rule, identifier) {
    const key = counterKey(rule, identifier);
    const count2 = await target.incr(key);
    if (count2 === 1) {
      await target.expire(key, rule.windowSeconds);
    } else {
      const ttl = await target.ttl(key);
      if (ttl < 0) await target.expire(key, rule.windowSeconds);
    }
    return { count: count2 };
  }
  async function consume(rule, identifier) {
    const windowMs = rule.windowSeconds * 1e3;
    const resetAtSeconds = Math.ceil((Date.now() + windowMs) / 1e3);
    if (!enabled) {
      return { allowed: true, limit: rule.max, remaining: rule.max, resetAtSeconds, degraded: false };
    }
    let count2;
    let degraded = false;
    try {
      if (!store.available) throw new Error("distributed store unavailable");
      ({ count: count2 } = await consumeOn(store, rule, identifier));
    } catch {
      degraded = true;
      counters.rateLimitDegradedTotal += 1;
      logger2.warn(
        { rule: rule.name },
        "rate limiting degraded to per-instance counters: Redis unavailable"
      );
      try {
        ({ count: count2 } = await consumeOn(fallback, rule, identifier));
      } catch (error) {
        logger2.error({ err: error, rule: rule.name }, "rate limit stores unavailable");
        counters.rateLimitBlockedTotal += 1;
        return { allowed: false, limit: rule.max, remaining: 0, resetAtSeconds, degraded: true };
      }
    }
    const allowed = count2 <= rule.max;
    if (allowed) counters.rateLimitAllowedTotal += 1;
    else counters.rateLimitBlockedTotal += 1;
    return {
      allowed,
      limit: rule.max,
      remaining: Math.max(0, rule.max - count2),
      resetAtSeconds,
      degraded
    };
  }
  return {
    consume,
    middleware(rule, identifier) {
      return (req, res, next) => {
        void (async () => {
          try {
            const result = await consume(rule, identifier(req));
            res.setHeader("RateLimit-Limit", String(result.limit));
            res.setHeader("RateLimit-Remaining", String(result.remaining));
            res.setHeader("RateLimit-Reset", String(result.resetAtSeconds));
            if (result.degraded) res.setHeader("X-RateLimit-Degraded", "per-instance");
            if (!result.allowed) {
              const retryAfter = Math.max(1, result.resetAtSeconds - Math.floor(Date.now() / 1e3));
              res.setHeader("Retry-After", String(retryAfter));
              next(rateLimited(retryAfter));
              return;
            }
            next();
          } catch (error) {
            logger2.error({ err: error, rule: rule.name }, "rate limiter failed unexpectedly");
            next();
          }
        })();
      };
    },
    metrics() {
      return { ...counters };
    }
  };
}
var byIp, byAccountAndIp;
var init_rate_limit = __esm({
  "src/infra/http/rate-limit.ts"() {
    init_tokens();
    init_app_error();
    byIp = (req) => req.ip ?? req.socket.remoteAddress ?? "unknown";
    byAccountAndIp = (req) => {
      const body = req.body;
      const raw = typeof body?.identifier === "string" ? body.identifier : typeof body?.email === "string" ? body.email : "";
      const account = raw.trim().toLowerCase();
      return `${byIp(req)}|${account}`;
    };
  }
});
function sanitiseRequestId(candidate) {
  if (typeof candidate !== "string") return null;
  const trimmed2 = candidate.trim();
  if (!REQUEST_ID_PATTERN.test(trimmed2)) return null;
  return trimmed2;
}
function requestIdMiddleware() {
  return (req, res, next) => {
    const incoming = sanitiseRequestId(req.headers[REQUEST_ID_HEADER]);
    const requestId = incoming ?? randomUUID();
    req.requestId = requestId;
    res.setHeader(REQUEST_ID_HEADER, requestId);
    next();
  };
}
function getRequestId(req) {
  return req.requestId ?? "unknown";
}
function serverTimingMiddleware() {
  return (_req, res, next) => {
    const startedAt = process.hrtime.bigint();
    const originalWriteHead = res.writeHead.bind(res);
    res.writeHead = ((...args) => {
      const totalMs = Number(process.hrtime.bigint() - startedAt) / 1e6;
      const existing = res.getHeader("Server-Timing");
      const value = `total;dur=${totalMs.toFixed(1)}`;
      res.setHeader("Server-Timing", existing ? `${String(existing)}, ${value}` : value);
      return originalWriteHead(...args);
    });
    next();
  };
}
function requestTimeoutMiddleware(timeoutMs, onTimeout) {
  return (req, res, next) => {
    const timer = setTimeout(() => {
      if (res.headersSent) return;
      onTimeout(req);
      res.status(503).json({
        error: {
          code: "SERVICE_DEGRADED",
          message: "The request took too long to process. Try again.",
          requestId: getRequestId(req)
        }
      });
    }, timeoutMs);
    timer.unref?.();
    const clear = () => clearTimeout(timer);
    res.on("finish", clear);
    res.on("close", clear);
    next();
  };
}
var REQUEST_ID_PATTERN;
var init_request_context = __esm({
  "src/infra/http/request-context.ts"() {
    init_dist();
    REQUEST_ID_PATTERN = /^[A-Za-z0-9._~-]{8,128}$/;
  }
});

// src/infra/http/idempotency.ts
function createIdempotencyMiddleware(options) {
  const { store, prefix, logger: logger2, ttlSeconds } = options;
  return (req, res, next) => {
    const rawKey = req.headers[IDEMPOTENCY_HEADER];
    if (typeof rawKey !== "string" || rawKey.trim().length < 8 || rawKey.length > 200) {
      next();
      return;
    }
    const key = `{${prefix}:idem}:${req.method}:${req.path}:${rawKey.trim()}`;
    req.idempotencyKey = rawKey.trim();
    void (async () => {
      try {
        if (!store.available) {
          logger2.warn(
            { route: req.path },
            "idempotency key ignored: Redis unavailable; database constraints remain authoritative"
          );
          next();
          return;
        }
        const fingerprint = fingerprintOf(req);
        const stored = await store.get(key);
        if (stored && stored !== IN_PROGRESS) {
          const parsed = JSON.parse(stored);
          if (parsed.requestFingerprint !== fingerprint) {
            next(
              new AppError(
                "IDEMPOTENCY_KEY_REUSED",
                "This idempotency key was already used for a different request"
              )
            );
            return;
          }
          res.setHeader("Idempotency-Replayed", "true");
          res.status(parsed.status).json(parsed.body);
          return;
        }
        if (stored === IN_PROGRESS) {
          res.setHeader("Retry-After", "2");
          next(
            new AppError(
              "CONFLICT",
              "An identical request is still being processed. Try again in a moment.",
              { details: { retryAfterSeconds: 2 } }
            )
          );
          return;
        }
        const claimed = await store.setIfAbsent(key, IN_PROGRESS, ttlSeconds);
        if (!claimed) {
          res.setHeader("Retry-After", "2");
          next(
            new AppError("CONFLICT", "An identical request is already in progress.", {
              details: { retryAfterSeconds: 2 }
            })
          );
          return;
        }
        const originalJson = res.json.bind(res);
        res.json = ((body) => {
          const status = res.statusCode;
          if (status < 500) {
            const payload = {
              status,
              body,
              requestFingerprint: fingerprint
            };
            void store.set(key, JSON.stringify(payload), ttlSeconds).catch(
              (error) => logger2.warn({ err: error }, "failed to persist idempotent response")
            );
          } else {
            void store.del([key]).catch(() => void 0);
          }
          return originalJson(body);
        });
        next();
      } catch (error) {
        logger2.error(
          { err: error, requestId: getRequestId(req) },
          "idempotency middleware failed; proceeding without replay protection"
        );
        next();
      }
    })();
  };
}
function fingerprintOf(req) {
  const body = req.body === void 0 ? "" : JSON.stringify(req.body);
  const query = JSON.stringify(req.query ?? {});
  return `${req.method}|${req.path}|${query}|${body.length}|${hashString(body)}`;
}
function hashString(value) {
  let hash2 = 2166136261;
  for (let i = 0; i < value.length; i += 1) {
    hash2 ^= value.charCodeAt(i);
    hash2 = Math.imul(hash2, 16777619);
  }
  return (hash2 >>> 0).toString(16);
}
var IN_PROGRESS;
var init_idempotency = __esm({
  "src/infra/http/idempotency.ts"() {
    init_dist();
    init_app_error();
    init_request_context();
    IN_PROGRESS = "__in_progress__";
  }
});
function randomSessionId() {
  return randomBytes(32).toString("base64url");
}
var RedisSessionStore, MemorySessionStore;
var init_session_store = __esm({
  "src/infra/session/session-store.ts"() {
    init_app_error();
    RedisSessionStore = class {
      constructor(store, prefix, logger2) {
        this.store = store;
        this.prefix = prefix;
        this.logger = logger2;
      }
      store;
      prefix;
      logger;
      sessionKey(sessionId) {
        return `{${this.prefix}:sess}:${sessionId}`;
      }
      userIndexKey(userId) {
        return `{${this.prefix}:sess}:u:${userId}`;
      }
      async isAvailable() {
        return this.store.available;
      }
      assertAvailable() {
        if (!this.store.available) {
          throw dependencyUnavailable("session");
        }
      }
      async create(input) {
        this.assertAvailable();
        const now = Date.now();
        const record = {
          id: randomSessionId(),
          userId: input.userId,
          roles: input.roles,
          primaryRole: input.primaryRole,
          permissions: input.permissions,
          tokenVersion: input.tokenVersion,
          csrfSecret: input.csrfSecret,
          createdAt: now,
          lastSeenAt: now,
          expiresAt: now + input.ttlSeconds * 1e3,
          ipAddress: input.ipAddress,
          userAgent: input.userAgent,
          rememberMe: input.rememberMe,
          privilegeVerifiedAt: null
        };
        await this.store.set(this.sessionKey(record.id), JSON.stringify(record), input.ttlSeconds);
        await this.addToUserIndex(input.userId, record.id, input.ttlSeconds);
        return record;
      }
      async addToUserIndex(userId, sessionId, ttlSeconds) {
        const key = this.userIndexKey(userId);
        const existing = await this.store.get(key);
        const ids = existing ? JSON.parse(existing) : [];
        if (!ids.includes(sessionId)) ids.push(sessionId);
        const bounded = ids.slice(-50);
        await this.store.set(key, JSON.stringify(bounded), Math.max(ttlSeconds, 86400));
      }
      async removeFromUserIndex(userId, sessionId) {
        const key = this.userIndexKey(userId);
        const existing = await this.store.get(key);
        if (!existing) return;
        const ids = JSON.parse(existing).filter((id) => id !== sessionId);
        await this.store.set(key, JSON.stringify(ids), 86400);
      }
      async get(sessionId) {
        this.assertAvailable();
        const raw = await this.store.get(this.sessionKey(sessionId));
        if (!raw) return null;
        try {
          return JSON.parse(raw);
        } catch {
          this.logger.warn({ sessionId }, "discarding corrupt session record");
          await this.store.del([this.sessionKey(sessionId)]);
          return null;
        }
      }
      async touch(sessionId, idleTtlSeconds, maxAbsoluteExpiryMs) {
        const record = await this.get(sessionId);
        if (!record) return null;
        const now = Date.now();
        const remainingMs = Math.min(maxAbsoluteExpiryMs - now, idleTtlSeconds * 1e3);
        if (remainingMs <= 0) {
          await this.destroy(sessionId);
          return null;
        }
        record.lastSeenAt = now;
        await this.store.set(this.sessionKey(sessionId), JSON.stringify(record), Math.ceil(remainingMs / 1e3));
        return record;
      }
      async destroy(sessionId) {
        const record = await this.get(sessionId).catch(() => null);
        await this.store.del([this.sessionKey(sessionId)]);
        if (record) await this.removeFromUserIndex(record.userId, sessionId);
      }
      async destroyAllForUser(userId) {
        this.assertAvailable();
        const raw = await this.store.get(this.userIndexKey(userId));
        const ids = raw ? JSON.parse(raw) : [];
        if (ids.length === 0) return 0;
        const removed = await this.store.del(ids.map((id) => this.sessionKey(id)));
        await this.store.del([this.userIndexKey(userId)]);
        return removed;
      }
      async listForUser(userId) {
        const raw = await this.store.get(this.userIndexKey(userId));
        const ids = raw ? JSON.parse(raw) : [];
        if (ids.length === 0) return [];
        const values = await this.store.mget(ids.map((id) => this.sessionKey(id)));
        return values.map((value) => value ? JSON.parse(value) : null).filter((record) => record !== null);
      }
    };
    MemorySessionStore = class {
      sessions = /* @__PURE__ */ new Map();
      byUser = /* @__PURE__ */ new Map();
      async isAvailable() {
        return true;
      }
      async create(input) {
        const now = Date.now();
        const record = {
          id: randomSessionId(),
          userId: input.userId,
          roles: input.roles,
          primaryRole: input.primaryRole,
          permissions: input.permissions,
          tokenVersion: input.tokenVersion,
          csrfSecret: input.csrfSecret,
          createdAt: now,
          lastSeenAt: now,
          expiresAt: now + input.ttlSeconds * 1e3,
          ipAddress: input.ipAddress,
          userAgent: input.userAgent,
          rememberMe: input.rememberMe,
          privilegeVerifiedAt: null
        };
        this.sessions.set(record.id, record);
        const set = this.byUser.get(input.userId) ?? /* @__PURE__ */ new Set();
        set.add(record.id);
        this.byUser.set(input.userId, set);
        return record;
      }
      async get(sessionId) {
        const record = this.sessions.get(sessionId);
        if (!record) return null;
        if (record.expiresAt <= Date.now()) {
          await this.destroy(sessionId);
          return null;
        }
        return record;
      }
      async touch(sessionId, idleTtlSeconds, maxAbsoluteExpiryMs) {
        const record = await this.get(sessionId);
        if (!record) return null;
        const now = Date.now();
        const idleExpiry = now + idleTtlSeconds * 1e3;
        record.lastSeenAt = now;
        record.expiresAt = Math.min(idleExpiry, maxAbsoluteExpiryMs);
        return record;
      }
      async destroy(sessionId) {
        const record = this.sessions.get(sessionId);
        this.sessions.delete(sessionId);
        if (record) this.byUser.get(record.userId)?.delete(sessionId);
      }
      async destroyAllForUser(userId) {
        const set = this.byUser.get(userId);
        if (!set) return 0;
        const count2 = set.size;
        for (const id of set) this.sessions.delete(id);
        this.byUser.delete(userId);
        return count2;
      }
      async listForUser(userId) {
        const set = this.byUser.get(userId);
        if (!set) return [];
        return [...set].map((id) => this.sessions.get(id)).filter((record) => record !== void 0);
      }
    };
  }
});
function toIso(value) {
  if (value === null || value === void 0) return null;
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "number") return new Date(value).toISOString();
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
}
function requireIso(value) {
  return toIso(value) ?? (/* @__PURE__ */ new Date(0)).toISOString();
}
function toCalendarDate(value) {
  const iso = toIso(value);
  return iso === null ? null : iso.slice(0, 10);
}
function toId(value) {
  if (value === null || value === void 0) return "";
  if (typeof value === "string") return value;
  if (value instanceof Types.ObjectId) return value.toHexString();
  if (typeof value === "object") {
    const candidate = value;
    if (candidate._id !== void 0) return toId(candidate._id);
    if (candidate.id !== void 0) return toId(candidate.id);
  }
  return typeof value === "number" || typeof value === "boolean" ? String(value) : "";
}
function toIdOrNull(value) {
  const id = toId(value);
  return id.length === 0 ? null : id;
}
function toNamedRef(value) {
  if (!value || typeof value !== "object") return null;
  const doc = value;
  const id = toId(doc._id ?? value);
  if (!id) return null;
  return {
    id,
    code: typeof doc.code === "string" ? doc.code : id.slice(-6),
    name: typeof doc.name === "string" ? doc.name : typeof doc.title === "string" ? doc.title : ""
  };
}
function toUserRef(value) {
  if (!value || typeof value !== "object") return null;
  const doc = value;
  const id = toId(doc._id ?? value);
  if (!id) return null;
  const name = typeof doc.fullName === "string" ? doc.fullName : typeof doc.name === "string" ? doc.name : "";
  return {
    id,
    name,
    email: typeof doc.email === "string" ? doc.email : null,
    photoUrl: typeof doc.photoUrl === "string" ? doc.photoUrl : null
  };
}
function truncateForAudit(value, maxLength = 500) {
  if (value === null || value === void 0) return value;
  if (typeof value === "string") {
    return value.length > maxLength ? `${value.slice(0, maxLength)}\u2026` : value;
  }
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "object") {
    if (Array.isArray(value)) return value.slice(0, 20).map((item) => truncateForAudit(item, maxLength));
    const objectId3 = value;
    if (typeof objectId3.toHexString === "function") return objectId3.toHexString();
    return value;
  }
  return value;
}
var init_serialisation = __esm({
  "src/infra/serialisation.ts"() {
  }
});

// src/infra/db/schema-conventions.ts
var baseSchemaOptions, versionField, archiveFields, actorFields, COLLECTIONS;
var init_schema_conventions = __esm({
  "src/infra/db/schema-conventions.ts"() {
    baseSchemaOptions = {
      timestamps: true,
      versionKey: false,
      minimize: false,
      strict: "throw",
      toJSON: { virtuals: false, getters: false },
      toObject: { virtuals: false, getters: false }
    };
    versionField = {
      version: { type: Number, required: true, default: 0, min: 0 }
    };
    archiveFields = {
      status: { type: String, required: true, enum: ["active", "archived"], default: "active" },
      archivedAt: { type: Date, default: null },
      archivedBy: { type: "ObjectId", ref: "User", default: null },
      archiveReason: { type: String, default: null, maxlength: 500 }
    };
    actorFields = {
      createdBy: { type: "ObjectId", ref: "User", default: null },
      updatedBy: { type: "ObjectId", ref: "User", default: null }
    };
    COLLECTIONS = {
      users: "users",
      studentProfiles: "student_profiles",
      facultyProfiles: "faculty_profiles",
      passwordResetTokens: "password_reset_tokens",
      departments: "departments",
      programmes: "programmes",
      academicYears: "academic_years",
      academicTerms: "academic_terms",
      batches: "batches",
      sections: "sections",
      courses: "courses",
      courseOfferings: "course_offerings",
      facultyAssignments: "faculty_assignments",
      enrolments: "enrolments",
      timetableEntries: "timetable_entries",
      classOccurrences: "class_occurrences",
      calendarEntries: "calendar_entries",
      attendanceSessions: "attendance_sessions",
      attendanceRecords: "attendance_records",
      assessmentDefinitions: "assessment_definitions",
      assessmentResults: "assessment_results",
      assessmentResultRevisions: "assessment_result_revisions",
      announcements: "announcements",
      announcementReads: "announcement_reads",
      notifications: "notifications",
      correctionRequests: "correction_requests",
      auditLogs: "audit_logs",
      institutionalSettings: "institutional_settings",
      attendancePolicies: "attendance_policies",
      assessmentSchemes: "assessment_schemes",
      importBatches: "import_batches",
      jobs: "jobs"
    };
  }
});

// src/modules/audit/audit.model.ts
var audit_model_exports = {};
__export(audit_model_exports, {
  AuditLogModel: () => AuditLogModel
});
var changeSchema, auditLogSchema, AuditLogModel;
var init_audit_model = __esm({
  "src/modules/audit/audit.model.ts"() {
    init_dist();
    init_schema_conventions();
    changeSchema = new Schema(
      {
        field: { type: String, required: true, maxlength: 120 },
        before: { type: Schema.Types.Mixed, default: null },
        after: { type: Schema.Types.Mixed, default: null }
      },
      { _id: false, versionKey: false }
    );
    auditLogSchema = new Schema(
      {
        action: { type: String, required: true, enum: AUDIT_ACTIONS },
        actorUserId: { type: "ObjectId", ref: "User", default: null },
        actorRole: { type: String, default: null, maxlength: 40 },
        actorName: { type: String, default: null, maxlength: 160 },
        resourceType: { type: String, required: true, maxlength: 64 },
        resourceId: { type: "ObjectId", default: null },
        resourceLabel: { type: String, default: null, maxlength: 240 },
        changes: { type: [changeSchema], required: true, default: [] },
        reason: { type: String, default: null, maxlength: 1e3 },
        requestId: { type: String, default: null, maxlength: 128 },
        ipAddress: { type: String, default: null, maxlength: 64 },
        userAgent: { type: String, default: null, maxlength: 512 },
        at: { type: Date, required: true, default: () => /* @__PURE__ */ new Date() }
      },
      { ...baseSchemaOptions, timestamps: false }
    );
    auditLogSchema.index({ at: -1 }, { name: "at_desc" });
    auditLogSchema.index({ resourceType: 1, resourceId: 1, at: -1 }, { name: "resource_at" });
    auditLogSchema.index({ actorUserId: 1, at: -1 }, { name: "actor_at" });
    auditLogSchema.index({ action: 1, at: -1 }, { name: "action_at" });
    auditLogSchema.index({ requestId: 1 }, { name: "request_id", sparse: true });
    AuditLogModel = model("AuditLog", auditLogSchema, COLLECTIONS.auditLogs);
  }
});

// src/modules/audit/audit.service.ts
function isSensitiveField(field) {
  const lower = field.toLowerCase();
  return SENSITIVE_FIELD_PATTERNS.some((pattern) => lower.includes(pattern));
}
function sanitiseChanges(changes) {
  return changes.filter((change) => !isSensitiveField(change.field)).map((change) => ({
    field: change.field,
    before: truncateForAudit(change.before),
    after: truncateForAudit(change.after)
  }));
}
function diffFields(before, after) {
  const changes = [];
  for (const [field, next] of Object.entries(after)) {
    const previous = before[field];
    if (!isEqual(previous, next)) {
      changes.push({ field, before: previous ?? null, after: next ?? null });
    }
  }
  return changes;
}
function isEqual(a, b) {
  if (a === b) return true;
  if (a === null || a === void 0 || b === null || b === void 0) return false;
  if (a instanceof Date && b instanceof Date) return a.getTime() === b.getTime();
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((item, index) => isEqual(item, b[index]));
  }
  if (typeof a === "object" && typeof b === "object") {
    return canonicalForm(a) === canonicalForm(b);
  }
  return false;
}
function canonicalForm(value) {
  const candidate = value;
  if (typeof candidate.toHexString === "function") return candidate.toHexString();
  if (typeof candidate.toString === "function" && candidate.toString !== Object.prototype.toString) {
    return candidate.toString();
  }
  return null;
}
function createAuditService(options) {
  const { logger: logger2 } = options;
  async function write(entry) {
    const document = {
      action: entry.action,
      actorUserId: entry.actor?.userId ?? null,
      actorRole: entry.actor?.role ?? null,
      actorName: entry.actor?.name ?? null,
      resourceType: entry.resourceType,
      resourceId: entry.resourceId ?? null,
      resourceLabel: entry.resourceLabel?.slice(0, 240) ?? null,
      changes: sanitiseChanges(entry.changes ?? []),
      reason: entry.reason?.slice(0, 1e3) ?? null,
      requestId: entry.requestId ?? null,
      ipAddress: entry.ipAddress ?? null,
      userAgent: entry.userAgent?.slice(0, 512) ?? null,
      at: /* @__PURE__ */ new Date()
    };
    if (entry.session) {
      await new AuditLogModel(document).save({ session: entry.session });
      return;
    }
    await AuditLogModel.create(document);
  }
  return {
    async record(entry) {
      try {
        await write(entry);
      } catch (error) {
        logger2.error(
          { err: error, action: entry.action, resourceId: entry.resourceId, requestId: entry.requestId },
          "failed to write audit entry"
        );
      }
    },
    async recordMany(entries) {
      for (const entry of entries) {
        await this.record(entry);
      }
    },
    async recordStandalone(entry) {
      await this.record(entry);
    }
  };
}
function auditLabel(action) {
  return AUDIT_ACTION_LABELS[action] ?? action;
}
var SENSITIVE_FIELD_PATTERNS;
var init_audit_service = __esm({
  "src/modules/audit/audit.service.ts"() {
    init_dist();
    init_serialisation();
    init_audit_model();
    SENSITIVE_FIELD_PATTERNS = [
      "password",
      "secret",
      "token",
      "cookie",
      "authorization",
      "credential",
      "salt",
      "hash",
      "apikey",
      "api_key",
      "privatekey"
    ];
  }
});
function buildDefaultInstitutionalSettings(institutionName) {
  return {
    key: "institution",
    institution: {
      name: institutionName,
      shortName: institutionName.slice(0, 40),
      timezone: "Asia/Kolkata",
      locale: "en-IN",
      academicCalendarStartMonth: 7,
      contactEmail: null
    },
    security: sessionSecuritySchema.parse({}),
    retention: retentionSchema.parse({}),
    permissions: { student: [], faculty: [], admin: [] },
    attendanceShortageMessage: "Your attendance in this subject is below the requirement. Please meet your faculty adviser.",
    reminders: {
      graceMinutes: 15,
      firstReminderMinutes: 15,
      secondReminderMinutes: 120,
      dailySummaryTime: "18:00",
      enabled: true,
      occurrenceHorizonDays: 28
    },
    revision: 1
  };
}
var attendancePolicyFieldsSchema, attendancePolicyRowSchema, AttendancePolicyModel, assessmentComponentFieldsSchema, assessmentSchemeFieldsSchema, assessmentSchemeRowSchema, AssessmentSchemeModel, attendanceReminderFieldsSchema2, institutionProfileFieldsSchema, sessionSecurityFieldsSchema, retentionFieldsSchema, settingsPermissionFieldsSchema, institutionalSettingsSchema2, InstitutionalSettingsModel;
var init_settings_model = __esm({
  "src/modules/settings/settings.model.ts"() {
    init_dist();
    init_schema_conventions();
    attendancePolicyFieldsSchema = new Schema(
      {
        minimumAttendancePercentage: { type: Number, required: true, default: 75, min: 0, max: 100 },
        lateCountsAsPresent: { type: Boolean, required: true, default: true },
        excusedExcludedFromConducted: { type: Boolean, required: true, default: true },
        correctionWindowHours: { type: Number, required: true, default: 72, min: 0, max: 720 },
        lockAfterCorrectionWindow: { type: Boolean, required: true, default: true },
        draftSessionsAffectStudents: {
          type: Boolean,
          required: true,
          default: false,
          validate: {
            validator: (value) => value === false,
            message: "Draft attendance sessions must never affect student figures"
          }
        },
        notifyOnShortage: { type: Boolean, required: true, default: true },
        shortageWarningMarginPercent: { type: Number, required: true, default: 5, min: 0, max: 25 }
      },
      { _id: false, versionKey: false, strict: "throw" }
    );
    attendancePolicyRowSchema = new Schema(
      {
        name: { type: String, required: true, trim: true, maxlength: 120 },
        scope: {
          type: String,
          required: true,
          enum: ["institution", "programme", "course_offering"],
          default: "institution"
        },
        scopeRefId: { type: Schema.Types.ObjectId, default: null },
        policy: { type: attendancePolicyFieldsSchema, required: true },
        ...archiveFields,
        ...actorFields
      },
      baseSchemaOptions
    );
    attendancePolicyRowSchema.index({ scope: 1, scopeRefId: 1 }, { unique: true, name: "uniq_scope_ref" });
    attendancePolicyRowSchema.index({ status: 1, scope: 1 }, { name: "status_scope" });
    AttendancePolicyModel = model(
      "AttendancePolicy",
      attendancePolicyRowSchema,
      COLLECTIONS.attendancePolicies
    );
    assessmentComponentFieldsSchema = new Schema(
      {
        key: { type: String, required: true, trim: true, maxlength: 40 },
        type: { type: String, required: true, enum: ["ct1", "ct2", "assignment"] },
        label: { type: String, required: true, trim: true, maxlength: 60 },
        weightagePercent: { type: Number, required: true, min: 0, max: 100 },
        defaultMaxMarks: { type: Number, required: true, min: 0.01, max: 1e3 },
        requiredCount: { type: Number, required: true, min: 1, max: 50, default: 1 },
        bestOfCount: { type: Number, default: null, min: 1, max: 50 },
        missingTreatment: { type: String, required: true, enum: ["zero", "exclude"], default: "zero" },
        requireComplete: { type: Boolean, required: true, default: false }
      },
      { _id: false, versionKey: false, strict: "throw" }
    );
    assessmentSchemeFieldsSchema = new Schema(
      {
        components: {
          type: [assessmentComponentFieldsSchema],
          required: true,
          validate: {
            validator: (value) => Array.isArray(value) && value.length > 0,
            message: "A scheme needs at least one component"
          }
        },
        rounding: { type: String, required: true, enum: ["none", "half_up", "floor"], default: "half_up" },
        roundingPrecision: { type: Number, required: true, min: 0, max: 2, default: 2 },
        requireAllComponentsPublished: { type: Boolean, required: true, default: false }
      },
      { _id: false, versionKey: false, strict: "throw" }
    );
    assessmentSchemeRowSchema = new Schema(
      {
        name: { type: String, required: true, trim: true, maxlength: 120 },
        scope: {
          type: String,
          required: true,
          enum: ["institution", "programme", "course_offering"],
          default: "institution"
        },
        scopeRefId: { type: Schema.Types.ObjectId, default: null },
        scheme: { type: assessmentSchemeFieldsSchema, required: true },
        ...archiveFields,
        ...actorFields
      },
      baseSchemaOptions
    );
    assessmentSchemeRowSchema.index({ scope: 1, scopeRefId: 1 }, { unique: true, name: "uniq_scope_ref" });
    AssessmentSchemeModel = model(
      "AssessmentScheme",
      assessmentSchemeRowSchema,
      COLLECTIONS.assessmentSchemes
    );
    attendanceReminderFieldsSchema2 = new Schema(
      {
        graceMinutes: { type: Number, required: true, default: 15, min: 0, max: 720 },
        firstReminderMinutes: { type: Number, required: true, default: 15, min: 0, max: 720 },
        secondReminderMinutes: { type: Number, required: true, default: 120, min: 1, max: 2880 },
        dailySummaryTime: { type: String, required: true, default: "18:00" },
        enabled: { type: Boolean, required: true, default: true },
        occurrenceHorizonDays: { type: Number, required: true, default: 28, min: 1, max: 120 }
      },
      { _id: false }
    );
    institutionProfileFieldsSchema = new Schema(
      {
        name: { type: String, required: true, trim: true, maxlength: 160 },
        shortName: { type: String, required: true, trim: true, maxlength: 40 },
        timezone: { type: String, required: true, default: "Asia/Kolkata", maxlength: 64 },
        locale: { type: String, required: true, default: "en-IN", maxlength: 16 },
        academicCalendarStartMonth: { type: Number, required: true, min: 1, max: 12, default: 7 },
        contactEmail: { type: String, default: null, maxlength: 254 }
      },
      { _id: false, versionKey: false, strict: "throw" }
    );
    sessionSecurityFieldsSchema = new Schema(
      {
        idleTimeoutMinutes: { type: Number, required: true, default: 60, min: 5, max: 1440 },
        absoluteTimeoutHours: { type: Number, required: true, default: 12, min: 1, max: 720 },
        rememberMeTimeoutDays: { type: Number, required: true, default: 14, min: 1, max: 90 },
        maxFailedLoginAttempts: { type: Number, required: true, default: 8, min: 3, max: 50 },
        lockoutMinutes: { type: Number, required: true, default: 15, min: 1, max: 1440 },
        rotateSessionOnPrivilegeChange: { type: Boolean, required: true, default: true }
      },
      { _id: false, versionKey: false, strict: "throw" }
    );
    retentionFieldsSchema = new Schema(
      {
        auditLogRetentionDays: { type: Number, required: true, default: 1825, min: 0, max: 3650 },
        jobRetentionDays: { type: Number, required: true, default: 30, min: 1, max: 365 },
        notificationRetentionDays: { type: Number, required: true, default: 180, min: 7, max: 730 },
        idempotencyRetentionHours: { type: Number, required: true, default: 24, min: 1, max: 168 }
      },
      { _id: false, versionKey: false, strict: "throw" }
    );
    settingsPermissionFieldsSchema = new Schema(
      {
        student: { type: [String], required: true, default: [] },
        faculty: { type: [String], required: true, default: [] },
        admin: { type: [String], required: true, default: [] }
      },
      { _id: false, versionKey: false, strict: "throw" }
    );
    institutionalSettingsSchema2 = new Schema(
      {
        key: { type: String, required: true, unique: true, default: "institution", immutable: true },
        institution: { type: institutionProfileFieldsSchema, required: true },
        security: { type: sessionSecurityFieldsSchema, required: true },
        retention: { type: retentionFieldsSchema, required: true },
        permissions: { type: settingsPermissionFieldsSchema, required: true },
        attendanceShortageMessage: {
          type: String,
          required: true,
          default: "Your attendance in this subject is below the requirement. Please meet your faculty adviser.",
          maxlength: 500
        },
        reminders: {
          type: attendanceReminderFieldsSchema2,
          required: true,
          default: () => ({
            graceMinutes: 15,
            firstReminderMinutes: 15,
            secondReminderMinutes: 120,
            dailySummaryTime: "18:00",
            enabled: true,
            occurrenceHorizonDays: 28
          })
        },
        revision: { type: Number, required: true, default: 1, min: 1 },
        ...actorFields
      },
      baseSchemaOptions
    );
    InstitutionalSettingsModel = model(
      "InstitutionalSettings",
      institutionalSettingsSchema2,
      COLLECTIONS.institutionalSettings
    );
  }
});
function createSettingsService(deps) {
  const MEMO_TTL_MS = 5e3;
  let memo = null;
  function invalidateLocalCache() {
    memo = null;
  }
  async function ensureExists(institutionName) {
    const existing = await InstitutionalSettingsModel.findOne({ key: "institution" });
    if (existing) return serialiseSettings(existing);
    const created = await InstitutionalSettingsModel.create({
      ...buildDefaultInstitutionalSettings(institutionName),
      permissions: {
        student: [...DEFAULT_ROLE_PERMISSIONS.student],
        faculty: [...DEFAULT_ROLE_PERMISSIONS.faculty],
        admin: [...PERMISSIONS]
      }
    });
    return serialiseSettings(created);
  }
  async function get() {
    if (memo && memo.expiresAt > Date.now()) return memo.value;
    const document = await InstitutionalSettingsModel.findOne({ key: "institution" });
    if (!document) {
      const created = await ensureExists("University");
      memo = { value: created, expiresAt: Date.now() + MEMO_TTL_MS };
      return created;
    }
    const value = serialiseSettings(document);
    memo = { value, expiresAt: Date.now() + MEMO_TTL_MS };
    return value;
  }
  async function update(patch, actorUserId) {
    const document = await InstitutionalSettingsModel.findOne({ key: "institution" });
    if (!document) throw referentialIntegrity("Institutional settings have not been initialised");
    if (patch["institution"]) {
      Object.assign(document.institution, patch["institution"]);
    }
    if (patch["security"]) {
      Object.assign(document.security, patch["security"]);
    }
    if (patch["retention"]) {
      Object.assign(document.retention, patch["retention"]);
    }
    if (patch["permissions"]) {
      Object.assign(document.permissions, patch["permissions"]);
    }
    if (typeof patch["attendanceShortageMessage"] === "string") {
      document.attendanceShortageMessage = patch["attendanceShortageMessage"];
    }
    document.updatedBy = actorUserId ? new Types.ObjectId(actorUserId) : null;
    document.revision += 1;
    sessionSecuritySchema.parse(toPlain(document.security));
    retentionSchema.parse(toPlain(document.retention));
    await document.save();
    invalidateLocalCache();
    deps.invalidate({ groups: ["settings"] });
    return serialiseSettings(document);
  }
  async function resolveAttendancePolicy(request) {
    const candidates = [
      { scope: "course_offering", ref: request.courseOfferingId ?? null },
      { scope: "programme", ref: request.programmeId ?? null },
      { scope: "institution", ref: null }
    ];
    for (const candidate of candidates) {
      if (candidate.scope !== "institution" && !candidate.ref) continue;
      const query = candidate.scope === "institution" ? { scope: "institution", status: "active" } : {
        scope: candidate.scope,
        scopeRefId: new Types.ObjectId(candidate.ref),
        status: "active"
      };
      const row = await AttendancePolicyModel.findOne(query).lean();
      if (row) {
        const policy = attendancePolicySchema.parse(row.policy);
        return { policy, source: candidate.scope, policyId: String(row._id) };
      }
    }
    return {
      policy: DEFAULT_ATTENDANCE_POLICY,
      source: "institution",
      policyId: null
    };
  }
  async function resolveAssessmentScheme(request) {
    const candidates = [
      { scope: "course_offering", ref: request.courseOfferingId ?? null },
      { scope: "programme", ref: request.programmeId ?? null },
      { scope: "institution", ref: null }
    ];
    for (const candidate of candidates) {
      if (candidate.scope !== "institution" && !candidate.ref) continue;
      const query = candidate.scope === "institution" ? { scope: "institution", status: "active" } : {
        scope: candidate.scope,
        scopeRefId: new Types.ObjectId(candidate.ref),
        status: "active"
      };
      const row = await AssessmentSchemeModel.findOne(query).lean();
      if (row) {
        return {
          scheme: assessmentSchemeSchema.parse(row.scheme),
          source: candidate.scope,
          schemeId: String(row._id),
          schemeName: String(row.name)
        };
      }
    }
    return {
      scheme: DEFAULT_ASSESSMENT_SCHEME,
      source: "institution",
      schemeId: null,
      schemeName: "Institution default"
    };
  }
  async function resolveEffectivePolicy(request) {
    const [settings, attendance, assessment] = await Promise.all([
      get(),
      resolveAttendancePolicy(request),
      resolveAssessmentScheme(request)
    ]);
    return {
      attendance: attendance.policy,
      assessmentScheme: assessment.scheme,
      attendanceSource: attendance.source,
      assessmentSchemeSource: assessment.source,
      institutionTimezone: settings.institution.timezone,
      shortageMessage: settings.attendanceShortageMessage
    };
  }
  async function rolePermissions(role) {
    const settings = await get();
    const configured = settings.permissions[role];
    if (configured.length > 0) return configured.filter(isPermission);
    return DEFAULT_ROLE_PERMISSIONS[role];
  }
  async function updateRolePermissions(role, permissions, actorUserId) {
    const filtered = permissions.filter(isPermission);
    const document = await InstitutionalSettingsModel.findOne({ key: "institution" });
    if (!document) throw referentialIntegrity("Institutional settings have not been initialised");
    document.permissions[role] = [...filtered];
    document.updatedBy = actorUserId ? new Types.ObjectId(actorUserId) : null;
    document.revision += 1;
    await document.save();
    invalidateLocalCache();
    deps.invalidate({ groups: ["settings", "dashboards", "users"] });
  }
  return {
    get,
    update,
    ensureExists,
    resolveAttendancePolicy,
    resolveAssessmentScheme,
    resolveEffectivePolicy,
    rolePermissions,
    updateRolePermissions,
    invalidateLocalCache,
    async listAttendancePolicies() {
      return AttendancePolicyModel.find().sort({ scope: 1, name: 1 }).lean();
    },
    async upsertAttendancePolicy(input, actorUserId) {
      const scope = input["scope"];
      const scopeRefId = scope === "institution" ? null : new Types.ObjectId(String(input["scopeRefId"]));
      const policy = attendancePolicySchema.parse(input["policy"]);
      const updated = await AttendancePolicyModel.findOneAndUpdate(
        { scope, scopeRefId },
        {
          $set: {
            name: String(input["name"]),
            scope,
            scopeRefId,
            policy,
            status: "active",
            updatedBy: actorUserId
          }
        },
        { upsert: true, new: true, setDefaultsOnInsert: true }
      ).lean();
      deps.invalidate({ groups: ["settings", "attendance", "dashboards"] });
      return updated;
    },
    async archiveAttendancePolicy(id, actorUserId, reason) {
      await AttendancePolicyModel.updateOne(
        { _id: new Types.ObjectId(id) },
        { $set: { status: "archived", archivedAt: /* @__PURE__ */ new Date(), archivedBy: actorUserId, archiveReason: reason } }
      );
      deps.invalidate({ groups: ["settings", "attendance", "dashboards"] });
    },
    async listAssessmentSchemes() {
      return AssessmentSchemeModel.find().sort({ scope: 1, name: 1 }).lean();
    },
    async upsertAssessmentScheme(input, actorUserId) {
      const scope = input["scope"];
      const scopeRefId = scope === "institution" ? null : new Types.ObjectId(String(input["scopeRefId"]));
      const scheme = assessmentSchemeSchema.parse(input["scheme"]);
      const updated = await AssessmentSchemeModel.findOneAndUpdate(
        { scope, scopeRefId },
        {
          $set: {
            name: String(input["name"]),
            scope,
            scopeRefId,
            scheme,
            status: "active",
            updatedBy: actorUserId
          }
        },
        { upsert: true, new: true, setDefaultsOnInsert: true }
      ).lean();
      deps.invalidate({ groups: ["settings", "assessments", "dashboards"] });
      return updated;
    },
    async archiveAssessmentScheme(id, actorUserId, reason) {
      await AssessmentSchemeModel.updateOne(
        { _id: new Types.ObjectId(id) },
        { $set: { status: "archived", archivedAt: /* @__PURE__ */ new Date(), archivedBy: actorUserId, archiveReason: reason } }
      );
      deps.invalidate({ groups: ["settings", "assessments", "dashboards"] });
    }
  };
}
function serialiseSettings(document) {
  return {
    institution: toPlain(document.institution),
    security: sessionSecuritySchema.parse(toPlain(document.security)),
    retention: retentionSchema.parse(toPlain(document.retention)),
    permissions: toPlain(document.permissions),
    attendanceShortageMessage: document.attendanceShortageMessage,
    reminders: attendanceReminderSettingsSchema.parse(toPlain(document.reminders)),
    updatedAt: requireIso(document.updatedAt)
  };
}
function toPlain(value) {
  if (value === null || value === void 0) return {};
  const candidate = value;
  const plain = typeof candidate.toObject === "function" ? candidate.toObject() : value;
  const { _id: _ignored, ...rest } = plain;
  return rest;
}
var init_settings_service = __esm({
  "src/modules/settings/settings.service.ts"() {
    init_dist();
    init_serialisation();
    init_app_error();
    init_settings_model();
  }
});
function applySecurityMiddleware(app, options) {
  const { env: env2 } = options;
  if (env2.TRUST_PROXY === "false") {
    app.set("trust proxy", false);
  } else if (env2.TRUST_PROXY === "true") {
    app.set("trust proxy", true);
  } else if (/^\d+$/.test(env2.TRUST_PROXY)) {
    app.set("trust proxy", Number.parseInt(env2.TRUST_PROXY, 10));
  } else {
    app.set("trust proxy", env2.TRUST_PROXY);
  }
  app.disable("x-powered-by");
  app.set("strict routing", false);
  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          "default-src": ["'none'"],
          "base-uri": ["'none'"],
          "form-action": ["'none'"],
          "frame-ancestors": ["'none'"],
          sandbox: []
        }
      },
      strictTransportSecurity: env2.NODE_ENV === "production" ? { maxAge: 63072e3, includeSubDomains: true, preload: true } : false,
      referrerPolicy: { policy: "no-referrer" },
      crossOriginResourcePolicy: { policy: "same-site" },
      crossOriginOpenerPolicy: { policy: "same-origin" },
      crossOriginEmbedderPolicy: false,
      xFrameOptions: { action: "deny" },
      noSniff: true,
      permittedCrossDomainPolicies: { permittedPolicies: "none" },
      originAgentCluster: true,
      dnsPrefetchControl: { allow: false }
    })
  );
  app.use((_req, res, next) => {
    if (!res.getHeader("Content-Security-Policy")) {
      res.setHeader("Content-Security-Policy", API_CSP);
    }
    next();
  });
  const allowedOrigins = new Set(env2.CORS_ORIGINS);
  const corsOptions = {
    origin(origin, callback) {
      if (!origin) {
        callback(null, true);
        return;
      }
      if (allowedOrigins.has(origin)) {
        callback(null, true);
        return;
      }
      options.logger.warn({ origin }, "blocked cross-origin request");
      callback(null, false);
    },
    credentials: true,
    methods: ["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
    allowedHeaders: ["content-type", "accept", CSRF_HEADER, "idempotency-key", "x-request-id"],
    exposedHeaders: ["x-request-id", "RateLimit-Limit", "RateLimit-Remaining", "RateLimit-Reset", "Retry-After"],
    maxAge: 600
  };
  app.use(cors(corsOptions));
  app.use(cookieParser(env2.SESSION_SECRET));
  app.use(
    express.json({
      limit: env2.REQUEST_BODY_LIMIT_BYTES,
      strict: true,
      type: ["application/json", "application/*+json"]
    })
  );
  app.use((error, _req, _res, next) => {
    const candidate = error;
    if (candidate?.type === "entity.too.large" || candidate?.status === 413) {
      next(payloadTooLarge(env2.REQUEST_BODY_LIMIT_BYTES));
      return;
    }
    if (candidate?.type === "entity.parse.failed" || candidate?.status === 400) {
      next(new AppError("VALIDATION_FAILED", "The request body is not valid JSON"));
      return;
    }
    if (candidate?.type === "charset.unsupported" || candidate?.type === "encoding.unsupported") {
      next(unsupportedMediaType("UTF-8 encoded JSON"));
      return;
    }
    next(error);
  });
}
function cookieOptions(env2, maxAgeMs) {
  return {
    httpOnly: true,
    sameSite: "lax",
    secure: env2.COOKIE_SECURE ?? env2.NODE_ENV === "production",
    domain: env2.COOKIE_DOMAIN,
    path: "/",
    maxAge: maxAgeMs
  };
}
function csrfCookieOptions(env2, maxAgeMs) {
  return { ...cookieOptions(env2, maxAgeMs), httpOnly: false };
}
var helmet, API_CSP;
var init_security = __esm({
  "src/infra/http/security.ts"() {
    init_dist();
    init_app_error();
    helmet = helmetModule.default ?? helmetModule;
    API_CSP = [
      "default-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
      "img-src 'none'",
      "script-src 'none'",
      "style-src 'none'",
      "connect-src 'none'",
      "sandbox"
    ].join("; ");
  }
});

// src/modules/users/user.serialiser.ts
var user_serialiser_exports = {};
__export(user_serialiser_exports, {
  asAccountStatus: () => asAccountStatus,
  sessionPublicId: () => sessionPublicId,
  toAccountDto: () => toAccountDto,
  toAuthSessionDto: () => toAuthSessionDto,
  toFacultyProfileDto: () => toFacultyProfileDto,
  toSessionUserDto: () => toSessionUserDto,
  toStudentProfileDto: () => toStudentProfileDto,
  toUserRef: () => toUserRef
});
function asAccountStatus(value) {
  return ACCOUNT_STATUS_SET.has(String(value)) ? value : "invited";
}
function asStudentStatus(value) {
  return STUDENT_PROFILE_STATUS_SET.has(String(value)) ? value : "archived";
}
function asFacultyStatus(value) {
  return FACULTY_PROFILE_STATUS_SET.has(String(value)) ? value : "archived";
}
function asUserRoles(values, primaryRole) {
  const roles = Array.isArray(values) ? values.filter((value) => USER_ROLE_SET.has(String(value))) : [];
  if (roles.length > 0) return [...new Set(roles)];
  const fallback = USER_ROLE_SET.has(String(primaryRole)) ? primaryRole : "student";
  return [fallback];
}
function asPrimaryRole(value, roles) {
  if (USER_ROLE_SET.has(String(value))) return value;
  return roles[0] ?? "student";
}
function toPermissionList(values) {
  if (!Array.isArray(values)) return [];
  const seen = /* @__PURE__ */ new Set();
  const result = [];
  for (const value of values) {
    const key = String(value);
    if (isPermission(key) && !seen.has(key)) {
      seen.add(key);
      result.push(key);
    }
  }
  return result;
}
function toNamedRefOrNull(value) {
  if (!value || typeof value !== "object") return null;
  const candidate = value;
  const labelled = typeof candidate.code === "string" || typeof candidate.name === "string" || typeof candidate.title === "string";
  return labelled ? toNamedRef(value) : null;
}
function toNullableString(value) {
  return typeof value === "string" && value.length > 0 ? value : null;
}
function toNullableNumber(value) {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}
function toCount(value) {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? Math.trunc(value) : 0;
}
function toStudentProfileDto(profile) {
  return {
    id: toId(profile._id),
    enrollmentNumber: profile.enrollmentNumber ?? "",
    fullName: profile.fullName ?? "",
    email: toNullableString(profile.email),
    phone: toNullableString(profile.phone),
    dateOfBirth: toIso(profile.dateOfBirth)?.slice(0, 10) ?? null,
    guardianName: toNullableString(profile.guardianName),
    guardianPhone: toNullableString(profile.guardianPhone),
    photoUrl: toNullableString(profile.photoUrl),
    admissionYear: toNullableNumber(profile.admissionYear),
    programme: toNamedRefOrNull(profile.programmeId),
    batch: toNamedRefOrNull(profile.batchId),
    section: toNamedRefOrNull(profile.sectionId),
    status: asStudentStatus(profile.status),
    timestamps: {
      createdAt: requireIso(profile.createdAt),
      updatedAt: requireIso(profile.updatedAt)
    }
  };
}
function toFacultyProfileDto(profile) {
  return {
    id: toId(profile._id),
    employeeCode: profile.employeeCode ?? "",
    fullName: profile.fullName ?? "",
    email: toNullableString(profile.email),
    phone: toNullableString(profile.phone),
    designation: toNullableString(profile.designation),
    joiningDate: toIso(profile.joiningDate)?.slice(0, 10) ?? null,
    photoUrl: toNullableString(profile.photoUrl),
    department: toNamedRefOrNull(profile.departmentId),
    status: asFacultyStatus(profile.status),
    timestamps: {
      createdAt: requireIso(profile.createdAt),
      updatedAt: requireIso(profile.updatedAt)
    }
  };
}
function toAccountDto(user, options) {
  const roles = asUserRoles(user.roles, user.primaryRole);
  const overrides = {
    granted: toPermissionList(user.permissionOverrides?.granted),
    revoked: toPermissionList(user.permissionOverrides?.revoked)
  };
  return {
    id: toId(user._id),
    email: toNullableString(user.email),
    name: user.name ?? "",
    roles,
    permissions: toPermissionList(options.permissions),
    permissionOverrides: overrides,
    status: asAccountStatus(user.status),
    mustChangePassword: user.mustChangePassword === true,
    lastLoginAt: toIso(user.lastLoginAt),
    failedLoginAttempts: toCount(user.failedLoginAttempts),
    lockedUntil: toIso(user.lockedUntil),
    createdAt: requireIso(user.createdAt),
    updatedAt: requireIso(user.updatedAt),
    student: options.studentProfile ? toStudentProfileDto(options.studentProfile) : null,
    faculty: options.facultyProfile ? toFacultyProfileDto(options.facultyProfile) : null
  };
}
function toSessionUserDto(principal, extras = {}) {
  const { user, studentProfile, facultyProfile } = principal;
  const roles = asUserRoles(user.roles, user.primaryRole);
  const programmeName = toNamedRefOrNull(studentProfile?.programmeId)?.name || extras.programmeName || null;
  const sectionName = toNamedRefOrNull(studentProfile?.sectionId)?.name || extras.sectionName || null;
  const departmentName = toNamedRefOrNull(facultyProfile?.departmentId)?.name || toNamedRefOrNull(studentProfile?.departmentId)?.name || extras.departmentName || null;
  return {
    id: toId(user._id),
    email: toNullableString(user.email),
    name: user.name ?? "",
    roles,
    primaryRole: asPrimaryRole(user.primaryRole, roles),
    permissions: toPermissionList(principal.permissions),
    status: asAccountStatus(user.status),
    mustChangePassword: user.mustChangePassword === true,
    photoUrl: toNullableString(studentProfile?.photoUrl ?? facultyProfile?.photoUrl),
    enrollmentNumber: toNullableString(studentProfile?.enrollmentNumber),
    employeeCode: toNullableString(facultyProfile?.employeeCode),
    departmentName: departmentName || null,
    programmeName: programmeName || null,
    sectionName: sectionName || null,
    lastLoginAt: toIso(user.lastLoginAt)
  };
}
function sessionPublicId(sessionId) {
  return sha256Hex(`ams:session:${sessionId}`).slice(0, 24);
}
function toAuthSessionDto(record, currentSessionId) {
  return {
    id: sessionPublicId(record.id),
    createdAt: requireIso(record.createdAt),
    lastSeenAt: requireIso(record.lastSeenAt),
    expiresAt: requireIso(record.expiresAt),
    ipAddress: toNullableString(record.ipAddress),
    userAgent: toNullableString(record.userAgent),
    current: currentSessionId !== void 0 && currentSessionId === record.id
  };
}
var ACCOUNT_STATUS_SET, USER_ROLE_SET, STUDENT_PROFILE_STATUS_SET, FACULTY_PROFILE_STATUS_SET;
var init_user_serialiser = __esm({
  "src/modules/users/user.serialiser.ts"() {
    init_dist();
    init_tokens();
    init_serialisation();
    ACCOUNT_STATUS_SET = new Set(ACCOUNT_STATUSES);
    USER_ROLE_SET = new Set(USER_ROLES);
    STUDENT_PROFILE_STATUS_SET = /* @__PURE__ */ new Set([
      "active",
      "graduated",
      "withdrawn",
      "archived"
    ]);
    FACULTY_PROFILE_STATUS_SET = /* @__PURE__ */ new Set(["active", "archived"]);
  }
});

// src/modules/users/faculty-profile.model.ts
var faculty_profile_model_exports = {};
__export(faculty_profile_model_exports, {
  FACULTY_PROFILE_STATUSES: () => FACULTY_PROFILE_STATUSES,
  FacultyProfileModel: () => FacultyProfileModel
});
var FACULTY_PROFILE_STATUSES, facultyProfileSchema, FacultyProfileModel;
var init_faculty_profile_model = __esm({
  "src/modules/users/faculty-profile.model.ts"() {
    init_schema_conventions();
    FACULTY_PROFILE_STATUSES = ["active", "archived"];
    facultyProfileSchema = new Schema(
      {
        userId: { type: "ObjectId", ref: "User", required: true },
        employeeCode: {
          type: String,
          required: true,
          trim: true,
          uppercase: true,
          maxlength: 80
        },
        fullName: { type: String, required: true, trim: true, maxlength: 120 },
        email: { type: String, default: null, trim: true, lowercase: true, maxlength: 254 },
        phone: { type: String, default: null, trim: true, maxlength: 20 },
        designation: { type: String, default: null, trim: true, maxlength: 80 },
        joiningDate: { type: Date, default: null },
        departmentId: { type: "ObjectId", ref: "Department", required: true },
        photoUrl: { type: String, default: null, trim: true, maxlength: 2048 },
        status: {
          type: String,
          required: true,
          enum: FACULTY_PROFILE_STATUSES,
          default: "active"
        },
        ...actorFields
      },
      baseSchemaOptions
    );
    facultyProfileSchema.index({ userId: 1 }, { unique: true, name: "uniq_user" });
    facultyProfileSchema.index({ employeeCode: 1 }, { unique: true, name: "uniq_employee_code" });
    facultyProfileSchema.index({ departmentId: 1, status: 1 }, { name: "department_status" });
    facultyProfileSchema.index(
      { fullName: "text", employeeCode: "text" },
      { name: "faculty_profile_text", weights: { fullName: 10, employeeCode: 5 } }
    );
    FacultyProfileModel = model(
      "FacultyProfile",
      facultyProfileSchema,
      COLLECTIONS.facultyProfiles
    );
  }
});

// src/modules/users/student-profile.model.ts
var student_profile_model_exports = {};
__export(student_profile_model_exports, {
  STUDENT_PROFILE_STATUSES: () => STUDENT_PROFILE_STATUSES,
  StudentProfileModel: () => StudentProfileModel
});
var STUDENT_PROFILE_STATUSES, studentProfileSchema, StudentProfileModel;
var init_student_profile_model = __esm({
  "src/modules/users/student-profile.model.ts"() {
    init_schema_conventions();
    STUDENT_PROFILE_STATUSES = [
      "active",
      "graduated",
      "withdrawn",
      "archived"
    ];
    studentProfileSchema = new Schema(
      {
        userId: { type: "ObjectId", ref: "User", required: true },
        enrollmentNumber: {
          type: String,
          required: true,
          trim: true,
          uppercase: true,
          maxlength: 80
        },
        fullName: { type: String, required: true, trim: true, maxlength: 120 },
        email: { type: String, default: null, trim: true, lowercase: true, maxlength: 254 },
        phone: { type: String, default: null, trim: true, maxlength: 20 },
        dateOfBirth: { type: Date, default: null },
        guardianName: { type: String, default: null, trim: true, maxlength: 120 },
        guardianPhone: { type: String, default: null, trim: true, maxlength: 20 },
        address: { type: String, default: null, trim: true, maxlength: 500 },
        photoUrl: { type: String, default: null, trim: true, maxlength: 2048 },
        admissionYear: { type: Number, required: true, min: 1900, max: 2200 },
        departmentId: { type: "ObjectId", ref: "Department", default: null },
        programmeId: { type: "ObjectId", ref: "Programme", required: true },
        batchId: { type: "ObjectId", ref: "Batch", required: true },
        sectionId: { type: "ObjectId", ref: "Section", required: true },
        rollNumber: { type: String, default: null, trim: true, maxlength: 40 },
        status: {
          type: String,
          required: true,
          enum: STUDENT_PROFILE_STATUSES,
          default: "active"
        },
        ...actorFields
      },
      baseSchemaOptions
    );
    studentProfileSchema.index({ userId: 1 }, { unique: true, name: "uniq_user" });
    studentProfileSchema.index({ enrollmentNumber: 1 }, { unique: true, name: "uniq_enrollment_number" });
    studentProfileSchema.index(
      { programmeId: 1, batchId: 1, sectionId: 1, status: 1 },
      { name: "programme_batch_section_status" }
    );
    studentProfileSchema.index(
      { fullName: "text", enrollmentNumber: "text" },
      { name: "student_profile_text", weights: { fullName: 10, enrollmentNumber: 5 } }
    );
    StudentProfileModel = model(
      "StudentProfile",
      studentProfileSchema,
      COLLECTIONS.studentProfiles
    );
  }
});

// src/modules/users/user.model.ts
var user_model_exports = {};
__export(user_model_exports, {
  UserModel: () => UserModel
});
var permissionOverridesSchema2, userSchema, UserModel;
var init_user_model = __esm({
  "src/modules/users/user.model.ts"() {
    init_dist();
    init_schema_conventions();
    permissionOverridesSchema2 = new Schema(
      {
        granted: { type: [String], required: true, default: [] },
        revoked: { type: [String], required: true, default: [] }
      },
      { _id: false, versionKey: false }
    );
    userSchema = new Schema(
      {
        email: {
          type: String,
          required: true,
          trim: true,
          lowercase: true,
          maxlength: 254
        },
        passwordHash: { type: String, required: false, default: null, select: false },
        name: { type: String, required: true, trim: true, maxlength: 120 },
        roles: {
          type: [String],
          required: true,
          enum: USER_ROLES,
          validate: {
            validator: (value) => Array.isArray(value) && value.length > 0,
            message: "An account must have at least one role"
          }
        },
        primaryRole: { type: String, required: true, enum: USER_ROLES },
        status: {
          type: String,
          required: true,
          enum: ACCOUNT_STATUSES,
          default: "invited"
        },
        statusReason: { type: String, default: null, maxlength: 300 },
        mustChangePassword: { type: Boolean, required: true, default: true },
        tokenVersion: { type: Number, required: true, default: 0, min: 0 },
        failedLoginAttempts: { type: Number, required: true, default: 0, min: 0 },
        lockedUntil: { type: Date, default: null },
        lastLoginAt: { type: Date, default: null },
        lastLoginIp: { type: String, default: null, maxlength: 64 },
        passwordChangedAt: { type: Date, default: null },
        permissionOverrides: { type: permissionOverridesSchema2, required: true, default: () => ({}) },
        ...actorFields
      },
      baseSchemaOptions
    );
    userSchema.index({ email: 1 }, { unique: true, name: "uniq_email" });
    userSchema.index({ roles: 1, status: 1 }, { name: "roles_status" });
    userSchema.index({ status: 1, createdAt: -1 }, { name: "status_created" });
    userSchema.index({ name: "text", email: "text" }, { name: "user_text", weights: { name: 10, email: 5 } });
    userSchema.virtual("isActiveAccount").get(function() {
      return this.status === "active";
    });
    UserModel = model("User", userSchema, COLLECTIONS.users);
  }
});
function createUsersService(deps, options = {}) {
  const hasher = options.passwordHasher ?? createPasswordHasher(deps.env);
  function isObjectId(value) {
    return Types.ObjectId.isValid(value);
  }
  function isModelRegistered(name) {
    return Object.prototype.hasOwnProperty.call(mongoose.models, name);
  }
  function requireModel(name) {
    if (!isModelRegistered(name)) {
      throw dependencyUnavailable(`${name} model`);
    }
    return mongoose.model(name);
  }
  function withPopulate(query, specs) {
    for (const spec of specs) {
      if (isModelRegistered(spec.model)) {
        query.populate({ path: spec.path, select: spec.select });
      }
    }
    return query;
  }
  function parseCalendarDate(value) {
    if (!value) return null;
    const parsed = /* @__PURE__ */ new Date(`${value}T00:00:00.000Z`);
    return Number.isNaN(parsed.getTime()) ? null : parsed;
  }
  function normaliseNullable(value) {
    if (value === null || value === void 0) return null;
    const trimmed2 = value.trim();
    return trimmed2.length === 0 ? null : trimmed2;
  }
  function toPage(query) {
    const page = query.page ?? 1;
    const pageSize = query.pageSize ?? 25;
    return { page, pageSize, skip: (page - 1) * pageSize };
  }
  function sortDirection(direction) {
    return direction === "asc" ? 1 : -1;
  }
  async function loadStudentProfile(userId) {
    return withPopulate(StudentProfileModel.findOne({ userId }), STUDENT_POPULATE);
  }
  async function loadFacultyProfile(userId) {
    return withPopulate(FacultyProfileModel.findOne({ userId }), FACULTY_POPULATE);
  }
  async function resolveStudentProfile(identifier) {
    if (!isObjectId(identifier)) return null;
    const byProfileId = await withPopulate(
      StudentProfileModel.findById(identifier),
      STUDENT_POPULATE
    );
    if (byProfileId) return byProfileId;
    return loadStudentProfile(identifier);
  }
  async function resolveFacultyProfile(identifier) {
    if (!isObjectId(identifier)) return null;
    const byProfileId = await withPopulate(
      FacultyProfileModel.findById(identifier),
      FACULTY_POPULATE
    );
    if (byProfileId) return byProfileId;
    return loadFacultyProfile(identifier);
  }
  async function resolveUser(identifier) {
    if (!isObjectId(identifier)) return null;
    const direct = await AccountsModel.findById(identifier);
    if (direct) return direct;
    const [student, faculty] = await Promise.all([
      StudentProfileModel.findOne({ userId: identifier }).select("userId"),
      FacultyProfileModel.findOne({ userId: identifier }).select("userId")
    ]);
    const owner = student ?? faculty;
    return owner ? AccountsModel.findById(owner.userId) : null;
  }
  async function permissionsFor(user) {
    const bundle = await deps.settings.rolePermissions(user.primaryRole);
    return resolvePermissions(user.primaryRole, bundle, {
      granted: user.permissionOverrides?.granted ?? [],
      revoked: user.permissionOverrides?.revoked ?? []
    });
  }
  async function assertAcademicPlacement(input, session) {
    const programmeModel = requireModel("Programme");
    const batchModel = requireModel("Batch");
    const sectionModel = requireModel("Section");
    const [programme, batch, section] = await Promise.all([
      programmeModel.findById(input.programmeId).session(session),
      batchModel.findById(input.batchId).session(session),
      sectionModel.findById(input.sectionId).session(session)
    ]);
    if (!programme) throw referentialIntegrity("The selected programme does not exist");
    if (!batch) throw referentialIntegrity("The selected batch does not exist");
    if (!section) throw referentialIntegrity("The selected section does not exist");
    const sectionBatchId = section.batchId;
    if (String(sectionBatchId) !== String(input.batchId)) {
      throw referentialIntegrity("The selected section does not belong to the selected batch");
    }
    const batchProgrammeId = batch.programmeId;
    if (batchProgrammeId && String(batchProgrammeId) !== String(input.programmeId)) {
      throw referentialIntegrity("The selected batch does not belong to the selected programme");
    }
  }
  async function assertSectionBelongsToBatch(sectionId, batchId, session) {
    const sectionModel = requireModel("Section");
    const section = await sectionModel.findById(sectionId).session(session);
    if (!section) throw referentialIntegrity("The selected section does not exist");
    if (String(section.batchId) !== String(batchId)) {
      throw referentialIntegrity("The selected section does not belong to the student's batch");
    }
  }
  async function assertDepartmentExists(departmentId, session) {
    const departmentModel = requireModel("Department");
    const department = await departmentModel.findById(departmentId).session(session);
    if (!department) throw referentialIntegrity("The selected department does not exist");
  }
  async function createStudent(input, actorUserId, options2 = {}) {
    const generatedPassword = input.password ? null : generateTemporaryPassword();
    const passwordHash = await hasher.hash(input.password ?? generatedPassword);
    const email = input.email.trim().toLowerCase();
    const enrollmentNumber = input.enrollmentNumber.trim().toUpperCase();
    const dateOfBirth = parseCalendarDate(input.dateOfBirth);
    const mustChangePassword = generatedPassword !== null ? true : input.requirePasswordChange;
    const created = await withTransaction(
      deps.mongo,
      async (session) => {
        await assertAcademicPlacement(
          { programmeId: input.programmeId, batchId: input.batchId, sectionId: input.sectionId },
          session
        );
        if (await AccountsModel.findOne({ email }).session(session)) {
          throw duplicateRecord("An account with this email address already exists", {
            field: "email"
          });
        }
        if (await StudentProfileModel.findOne({ enrollmentNumber }).session(session)) {
          throw duplicateRecord("A student with this enrolment number already exists", {
            field: "enrollmentNumber"
          });
        }
        const [user] = await AccountsModel.create(
          [
            {
              email,
              passwordHash,
              name: input.fullName,
              roles: ["student"],
              primaryRole: "student",
              status: "active",
              statusReason: null,
              mustChangePassword,
              createdBy: actorUserId,
              updatedBy: actorUserId
            }
          ],
          { session }
        );
        const [studentProfile] = await StudentProfileModel.create(
          [
            {
              userId: user._id,
              enrollmentNumber,
              fullName: input.fullName,
              email,
              phone: normaliseNullable(input.phone),
              dateOfBirth,
              guardianName: normaliseNullable(input.guardianName),
              guardianPhone: normaliseNullable(input.guardianPhone),
              admissionYear: input.admissionYear,
              programmeId: new Types.ObjectId(input.programmeId),
              batchId: new Types.ObjectId(input.batchId),
              sectionId: new Types.ObjectId(input.sectionId),
              status: "active",
              createdBy: actorUserId,
              updatedBy: actorUserId
            }
          ],
          { session }
        );
        if (options2.enrolOfferingIds && options2.enrolOfferingIds.length > 0) {
          await enrolIntoOfferings(user._id, options2.enrolOfferingIds, actorUserId, session);
        }
        await deps.audit.record({
          action: "user.created",
          resourceType: "User",
          resourceId: String(user._id),
          resourceLabel: `${input.fullName} (${enrollmentNumber})`,
          actor: { userId: actorUserId },
          changes: diffFields(
            {},
            {
              email,
              name: input.fullName,
              roles: ["student"],
              primaryRole: "student",
              status: "active",
              enrollmentNumber,
              programmeId: input.programmeId,
              batchId: input.batchId,
              sectionId: input.sectionId
            }
          ),
          session
        });
        return { user, studentProfile };
      },
      { logger: deps.logger, label: "users.createStudent" }
    );
    return {
      user: created.user,
      studentProfile: created.studentProfile,
      facultyProfile: null,
      temporaryPassword: generatedPassword
    };
  }
  async function createFaculty(input, actorUserId) {
    const generatedPassword = input.password ? null : generateTemporaryPassword();
    const passwordHash = await hasher.hash(input.password ?? generatedPassword);
    const email = input.email.trim().toLowerCase();
    const employeeCode = input.employeeCode.trim().toUpperCase();
    const joiningDate = parseCalendarDate(input.joiningDate);
    const mustChangePassword = generatedPassword !== null ? true : input.requirePasswordChange;
    const created = await withTransaction(
      deps.mongo,
      async (session) => {
        await assertDepartmentExists(input.departmentId, session);
        if (await AccountsModel.findOne({ email }).session(session)) {
          throw duplicateRecord("An account with this email address already exists", {
            field: "email"
          });
        }
        if (await FacultyProfileModel.findOne({ employeeCode }).session(session)) {
          throw duplicateRecord("A faculty member with this employee code already exists", {
            field: "employeeCode"
          });
        }
        const [user] = await AccountsModel.create(
          [
            {
              email,
              passwordHash,
              name: input.fullName,
              roles: ["faculty"],
              primaryRole: "faculty",
              status: "active",
              statusReason: null,
              mustChangePassword,
              createdBy: actorUserId,
              updatedBy: actorUserId
            }
          ],
          { session }
        );
        const [facultyProfile] = await FacultyProfileModel.create(
          [
            {
              userId: user._id,
              employeeCode,
              fullName: input.fullName,
              email,
              phone: normaliseNullable(input.phone),
              designation: normaliseNullable(input.designation),
              joiningDate,
              departmentId: new Types.ObjectId(input.departmentId),
              status: "active",
              createdBy: actorUserId,
              updatedBy: actorUserId
            }
          ],
          { session }
        );
        await deps.audit.record({
          action: "user.created",
          resourceType: "User",
          resourceId: String(user._id),
          resourceLabel: `${input.fullName} (${employeeCode})`,
          actor: { userId: actorUserId },
          changes: diffFields(
            {},
            {
              email,
              name: input.fullName,
              roles: ["faculty"],
              primaryRole: "faculty",
              status: "active",
              employeeCode,
              departmentId: input.departmentId
            }
          ),
          session
        });
        return { user, facultyProfile };
      },
      { logger: deps.logger, label: "users.createFaculty" }
    );
    return {
      user: created.user,
      studentProfile: null,
      facultyProfile: created.facultyProfile,
      temporaryPassword: generatedPassword
    };
  }
  async function enrolIntoOfferings(studentUserId, offeringIds, actorUserId, session) {
    const offeringModel = requireModel("CourseOffering");
    const enrolmentModel = requireModel("Enrolment");
    const unique = [...new Set(offeringIds)];
    const offerings = await offeringModel.find({ _id: { $in: unique.map((id) => new Types.ObjectId(id)) } }).session(session);
    const found = new Set(offerings.map((offering) => String(offering._id)));
    for (const id of unique) {
      if (!found.has(id)) {
        throw referentialIntegrity(`Course offering ${id} does not exist`);
      }
    }
    await enrolmentModel.create(
      unique.map((courseOfferingId) => ({
        courseOfferingId: new Types.ObjectId(courseOfferingId),
        studentUserId,
        status: "active",
        enrolledAt: /* @__PURE__ */ new Date(),
        enrolledBy: actorUserId
      })),
      { session }
    );
  }
  async function updateStudent(identifier, input, actorUserId) {
    const existing = await resolveStudentProfile(identifier);
    if (!existing) throw notFound("Student", identifier);
    if (input.sectionId !== void 0) {
      await assertSectionBelongsToBatch(input.sectionId, existing.batchId, null);
    }
    return withTransaction(
      deps.mongo,
      async (session) => {
        const profile = await StudentProfileModel.findById(existing._id).session(session);
        if (!profile) throw notFound("Student", identifier);
        const patch = {};
        if (input.fullName !== void 0) patch["fullName"] = input.fullName;
        if (input.email !== void 0) patch["email"] = input.email.trim().toLowerCase();
        if (input.phone !== void 0) patch["phone"] = normaliseNullable(input.phone);
        if (input.dateOfBirth !== void 0) patch["dateOfBirth"] = parseCalendarDate(input.dateOfBirth);
        if (input.guardianName !== void 0) patch["guardianName"] = normaliseNullable(input.guardianName);
        if (input.guardianPhone !== void 0) patch["guardianPhone"] = normaliseNullable(input.guardianPhone);
        if (input.photoUrl !== void 0) patch["photoUrl"] = normaliseNullable(input.photoUrl);
        if (input.sectionId !== void 0) patch["sectionId"] = new Types.ObjectId(input.sectionId);
        if (input.status !== void 0) patch["status"] = input.status;
        const before = {};
        for (const field of Object.keys(patch)) before[field] = profile.get(field) ?? null;
        profile.set(patch);
        profile.set("updatedBy", actorUserId);
        await profile.save({ session });
        const accountPatch = { updatedBy: actorUserId };
        if (input.fullName !== void 0) accountPatch["name"] = input.fullName;
        if (input.email !== void 0) accountPatch["email"] = input.email.trim().toLowerCase();
        if (Object.keys(accountPatch).length > 1) {
          await AccountsModel.updateOne({ _id: profile.userId }, { $set: accountPatch }, { session: session ?? void 0 });
        }
        await deps.audit.record({
          action: "user.updated",
          resourceType: "StudentProfile",
          resourceId: String(profile._id),
          resourceLabel: profile.fullName,
          actor: { userId: actorUserId },
          changes: diffFields(before, patch),
          session
        });
        return profile;
      },
      { logger: deps.logger, label: "users.updateStudent" }
    );
  }
  async function updateFaculty(identifier, input, actorUserId) {
    const existing = await resolveFacultyProfile(identifier);
    if (!existing) throw notFound("Faculty member", identifier);
    if (input.departmentId !== void 0) {
      await assertDepartmentExists(input.departmentId, null);
    }
    return withTransaction(
      deps.mongo,
      async (session) => {
        const profile = await FacultyProfileModel.findById(existing._id).session(session);
        if (!profile) throw notFound("Faculty member", identifier);
        const patch = {};
        if (input.fullName !== void 0) patch["fullName"] = input.fullName;
        if (input.email !== void 0) patch["email"] = input.email.trim().toLowerCase();
        if (input.phone !== void 0) patch["phone"] = normaliseNullable(input.phone);
        if (input.designation !== void 0) patch["designation"] = normaliseNullable(input.designation);
        if (input.joiningDate !== void 0) patch["joiningDate"] = parseCalendarDate(input.joiningDate);
        if (input.photoUrl !== void 0) patch["photoUrl"] = normaliseNullable(input.photoUrl);
        if (input.departmentId !== void 0) patch["departmentId"] = new Types.ObjectId(input.departmentId);
        if (input.status !== void 0) patch["status"] = input.status;
        const before = {};
        for (const field of Object.keys(patch)) before[field] = profile.get(field) ?? null;
        profile.set(patch);
        profile.set("updatedBy", actorUserId);
        await profile.save({ session });
        const accountPatch = { updatedBy: actorUserId };
        if (input.fullName !== void 0) accountPatch["name"] = input.fullName;
        if (input.email !== void 0) accountPatch["email"] = input.email.trim().toLowerCase();
        if (Object.keys(accountPatch).length > 1) {
          await AccountsModel.updateOne({ _id: profile.userId }, { $set: accountPatch }, { session: session ?? void 0 });
        }
        await deps.audit.record({
          action: "user.updated",
          resourceType: "FacultyProfile",
          resourceId: String(profile._id),
          resourceLabel: profile.fullName,
          actor: { userId: actorUserId },
          changes: diffFields(before, patch),
          session
        });
        return profile;
      },
      { logger: deps.logger, label: "users.updateFaculty" }
    );
  }
  async function updateAccountStatus(identifier, input, actorUserId) {
    const account = await resolveUser(identifier);
    if (!account) throw notFound("Account", identifier);
    const status = input.status;
    const reason = input.reason ?? null;
    const updated = await withTransaction(
      deps.mongo,
      async (session) => {
        const user = await AccountsModel.findById(account._id).session(session);
        if (!user) throw notFound("Account", identifier);
        const before = { status: user.status, statusReason: user.statusReason ?? null };
        user.status = status;
        user.statusReason = reason;
        if (status !== "active") {
          user.tokenVersion += 1;
        } else {
          user.failedLoginAttempts = 0;
          user.lockedUntil = null;
        }
        user.set("updatedBy", actorUserId);
        await user.save({ session });
        await deps.audit.record({
          action: "user.status_changed",
          resourceType: "User",
          resourceId: String(user._id),
          resourceLabel: user.email,
          actor: { userId: actorUserId },
          changes: diffFields(before, { status: user.status, statusReason: user.statusReason }),
          reason,
          session
        });
        return user;
      },
      { logger: deps.logger, label: "users.updateAccountStatus" }
    );
    if (status !== "active") {
      await deps.sessions.destroyAllForUser(String(updated._id));
    }
    return updated;
  }
  async function updateAccountPermissions(identifier, overrides, actorUserId) {
    const granted = [...new Set(overrides.granted ?? [])];
    const revoked = [...new Set(overrides.revoked ?? [])];
    const unknown = [...granted, ...revoked].filter((key) => !isKnownPermission(key));
    if (unknown.length > 0) {
      throw validationError("Some permissions are not recognised", [
        {
          path: "permissions",
          code: "invalid_enum_value",
          message: `Unknown permission${unknown.length === 1 ? "" : "s"}: ${unknown.join(", ")}`
        }
      ]);
    }
    const both = granted.filter((key) => revoked.includes(key));
    if (both.length > 0) {
      throw validationError("A permission cannot be both granted and revoked", [
        {
          path: "permissions",
          code: "custom",
          message: `Granted and revoked at the same time: ${both.join(", ")}`
        }
      ]);
    }
    const account = await resolveUser(identifier);
    if (!account) throw notFound("Account", identifier);
    const before = {
      granted: [...account.permissionOverrides?.granted ?? []],
      revoked: [...account.permissionOverrides?.revoked ?? []]
    };
    const updated = await AccountsModel.findByIdAndUpdate(
      account._id,
      {
        $set: {
          permissionOverrides: { granted, revoked },
          updatedBy: actorUserId
        }
      },
      { new: true, runValidators: true }
    );
    if (!updated) throw notFound("Account", identifier);
    await deps.audit.record({
      action: "user.permissions_changed",
      resourceType: "User",
      resourceId: String(updated._id),
      resourceLabel: updated.email,
      actor: { userId: actorUserId },
      changes: diffFields(before, { granted, revoked })
    });
    await deps.cache.invalidate({ groups: ["users", "dashboards"] });
    return updated;
  }
  async function resetPasswordByAdmin(identifier, input, actorUserId) {
    const account = await resolveUser(identifier);
    if (!account) throw notFound("Account", identifier);
    const generatedPassword = input.newPassword ? null : generateTemporaryPassword();
    const passwordHash = await hasher.hash(input.newPassword ?? generatedPassword);
    const mustChangePassword = generatedPassword !== null ? true : input.requirePasswordChange;
    const updated = await AccountsModel.findByIdAndUpdate(
      account._id,
      {
        $set: {
          passwordHash,
          mustChangePassword,
          passwordChangedAt: /* @__PURE__ */ new Date(),
          updatedBy: actorUserId
        },
        $inc: { tokenVersion: 1 }
      },
      { new: true, runValidators: true }
    );
    if (!updated) throw notFound("Account", identifier);
    await deps.sessions.destroyAllForUser(String(updated._id));
    await deps.audit.record({
      action: "user.password_reset_by_admin",
      resourceType: "User",
      resourceId: String(updated._id),
      resourceLabel: updated.email,
      actor: { userId: actorUserId },
      reason: input.newPassword ? "Administrator set a new password" : "Administrator issued a temporary password"
    });
    return { user: updated, temporaryPassword: generatedPassword };
  }
  async function findById(id) {
    if (!isObjectId(id)) return null;
    return AccountsModel.findById(id);
  }
  async function findByEmail(email) {
    const normalised = email.trim().toLowerCase();
    if (!normalised) return null;
    return AccountsModel.findOne({ email: normalised });
  }
  async function findByIdentifier(identifier) {
    const raw = identifier.trim();
    if (raw.length === 0) return null;
    const email = raw.toLowerCase();
    const code = raw.toUpperCase();
    const [byEmail, studentByCode, facultyByCode] = await Promise.all([
      AccountsModel.findOne({ email }).select("+passwordHash"),
      StudentProfileModel.findOne({ enrollmentNumber: code }).select("userId"),
      FacultyProfileModel.findOne({ employeeCode: code }).select("userId")
    ]);
    let account = byEmail;
    if (!account && studentByCode) {
      account = await AccountsModel.findById(studentByCode.userId).select("+passwordHash");
    }
    if (!account && facultyByCode) {
      account = await AccountsModel.findById(facultyByCode.userId).select("+passwordHash");
    }
    if (!account) return null;
    const [studentProfile, facultyProfile] = await Promise.all([
      loadStudentProfile(account._id),
      loadFacultyProfile(account._id)
    ]);
    return { user: account, studentProfile, facultyProfile };
  }
  async function loadPrincipal(userId) {
    if (!isObjectId(userId)) return null;
    const user = await AccountsModel.findById(userId);
    if (!user) return null;
    const [studentProfile, facultyProfile, permissions] = await Promise.all([
      loadStudentProfile(user._id),
      loadFacultyProfile(user._id),
      permissionsFor(user)
    ]);
    return { user, studentProfile, facultyProfile, permissions };
  }
  async function getStudentById(id) {
    const profile = await resolveStudentProfile(id);
    if (!profile) throw notFound("Student", id);
    return profile;
  }
  async function getFacultyById(id) {
    const profile = await resolveFacultyProfile(id);
    if (!profile) throw notFound("Faculty member", id);
    return profile;
  }
  async function listStudents(query) {
    const filter = {};
    if (query.programmeId) filter.programmeId = new Types.ObjectId(query.programmeId);
    if (query.batchId) filter.batchId = new Types.ObjectId(query.batchId);
    if (query.sectionId) filter.sectionId = new Types.ObjectId(query.sectionId);
    if (query.status) filter.status = query.status;
    if (query.search) filter.$text = { $search: normaliseSearchTerm(query.search) };
    if (query.accountStatus) {
      const matchingUserIds = await AccountsModel.distinct("_id", {
        status: query.accountStatus
      });
      filter.userId = { $in: matchingUserIds };
    }
    const { pageSize, skip } = toPage(query);
    const sort = { [query.sortBy]: sortDirection(query.sortDir) };
    const itemsQuery = withPopulate(
      StudentProfileModel.find(filter).select(STUDENT_PROJECTION).sort(sort).skip(skip).limit(pageSize),
      STUDENT_POPULATE
    );
    const [items, total] = await Promise.all([
      itemsQuery,
      StudentProfileModel.countDocuments(filter)
    ]);
    return { items, total };
  }
  async function listFaculty(query) {
    const filter = {};
    if (query.departmentId) filter.departmentId = new Types.ObjectId(query.departmentId);
    if (query.status) filter.status = query.status;
    if (query.search) filter.$text = { $search: normaliseSearchTerm(query.search) };
    if (query.accountStatus) {
      const matchingUserIds = await AccountsModel.distinct("_id", {
        status: query.accountStatus
      });
      filter.userId = { $in: matchingUserIds };
    }
    const { pageSize, skip } = toPage(query);
    const sort = { [query.sortBy]: sortDirection(query.sortDir) };
    const itemsQuery = withPopulate(
      FacultyProfileModel.find(filter).select(FACULTY_PROJECTION).sort(sort).skip(skip).limit(pageSize),
      FACULTY_POPULATE
    );
    const [items, total] = await Promise.all([
      itemsQuery,
      FacultyProfileModel.countDocuments(filter)
    ]);
    return { items, total };
  }
  async function listAccounts(query) {
    const filter = {};
    if (query.status) filter.status = query.status;
    if (query.role) filter.roles = query.role;
    if (query.search) filter.$text = { $search: normaliseSearchTerm(query.search) };
    const sortBy = query.sortBy && ACCOUNT_SORT_FIELDS.has(query.sortBy) ? query.sortBy : "createdAt";
    const { pageSize, skip } = toPage(query);
    const itemsQuery = AccountsModel.find(filter).select(USER_PROJECTION).sort({ [sortBy]: sortDirection(query.sortDir) }).skip(skip).limit(pageSize);
    const [users, total] = await Promise.all([itemsQuery, AccountsModel.countDocuments(filter)]);
    const userIds = users.map((user) => user._id);
    const studentQuery = withPopulate(
      StudentProfileModel.find({ userId: { $in: userIds } }).select(STUDENT_PROJECTION),
      STUDENT_POPULATE
    );
    const facultyQuery = withPopulate(
      FacultyProfileModel.find({ userId: { $in: userIds } }).select(FACULTY_PROJECTION),
      FACULTY_POPULATE
    );
    const [students, faculty] = await Promise.all([studentQuery, facultyQuery]);
    const studentByUser = new Map(students.map((profile) => [String(profile.userId), profile]));
    const facultyByUser = new Map(faculty.map((profile) => [String(profile.userId), profile]));
    const roleBundles = /* @__PURE__ */ new Map();
    for (const role of new Set(users.map((user) => user.primaryRole))) {
      roleBundles.set(role, await deps.settings.rolePermissions(role));
    }
    const items = users.map((user) => ({
      user,
      studentProfile: studentByUser.get(String(user._id)) ?? null,
      facultyProfile: facultyByUser.get(String(user._id)) ?? null,
      permissions: resolvePermissions(user.primaryRole, roleBundles.get(user.primaryRole), {
        granted: user.permissionOverrides?.granted ?? [],
        revoked: user.permissionOverrides?.revoked ?? []
      })
    }));
    return { items, total };
  }
  async function updateOwnProfile(userId, input) {
    const [student, faculty] = await Promise.all([
      StudentProfileModel.findOne({ userId }),
      FacultyProfileModel.findOne({ userId })
    ]);
    if (student) {
      const patch = {};
      if (input.phone !== void 0) patch["phone"] = normaliseNullable(input.phone);
      if (input.guardianName !== void 0) patch["guardianName"] = normaliseNullable(input.guardianName);
      if (input.guardianPhone !== void 0) patch["guardianPhone"] = normaliseNullable(input.guardianPhone);
      if (input.photoUrl !== void 0) patch["photoUrl"] = normaliseNullable(input.photoUrl);
      const before = {};
      for (const field of Object.keys(patch)) before[field] = student.get(field) ?? null;
      student.set(patch);
      student.set("updatedBy", userId);
      await student.save();
      await deps.audit.record({
        action: "user.updated",
        resourceType: "StudentProfile",
        resourceId: String(student._id),
        resourceLabel: student.fullName,
        actor: { userId },
        changes: diffFields(before, patch)
      });
      return student;
    }
    if (faculty) {
      if (input.guardianName !== void 0 || input.guardianPhone !== void 0) {
        throw validationError("Guardian contact details do not apply to faculty accounts", [
          {
            path: "guardianName",
            code: "custom",
            message: "Not applicable to a faculty account"
          }
        ]);
      }
      const patch = {};
      if (input.phone !== void 0) patch["phone"] = normaliseNullable(input.phone);
      if (input.photoUrl !== void 0) patch["photoUrl"] = normaliseNullable(input.photoUrl);
      const before = {};
      for (const field of Object.keys(patch)) before[field] = faculty.get(field) ?? null;
      faculty.set(patch);
      faculty.set("updatedBy", userId);
      await faculty.save();
      await deps.audit.record({
        action: "user.updated",
        resourceType: "FacultyProfile",
        resourceId: String(faculty._id),
        resourceLabel: faculty.fullName,
        actor: { userId },
        changes: diffFields(before, patch)
      });
      return faculty;
    }
    throw notFound("Profile for this account");
  }
  async function changeOwnEmail(userId, input) {
    const user = await AccountsModel.findById(userId).select("+passwordHash");
    if (!user) throw notFound("Account", userId);
    if (!user.passwordHash) {
      throw validationError("This account has no password yet; complete your account setup first", [
        { path: "currentPassword", code: "custom", message: "No password is set on this account" }
      ]);
    }
    const verified = await hasher.verify(user.passwordHash, input.currentPassword);
    if (!verified) {
      throw validationError("Your current password is not correct", [
        { path: "currentPassword", code: "invalid", message: "Not the account's current password" }
      ]);
    }
    const email = input.email.trim().toLowerCase();
    if (email === user.email) return user;
    return withTransaction(
      deps.mongo,
      async (session) => {
        const taken = await AccountsModel.findOne({ email, _id: { $ne: user._id } }).session(session);
        if (taken) {
          throw duplicateRecord("That email address is already in use", { field: "email" });
        }
        const updated = await AccountsModel.findByIdAndUpdate(
          user._id,
          { $set: { email, updatedBy: userId } },
          { new: true, session, runValidators: true }
        );
        if (!updated) throw notFound("Account", userId);
        await Promise.all([
          StudentProfileModel.updateOne(
            { userId: user._id },
            { $set: { email } },
            { session: session ?? void 0 }
          ),
          FacultyProfileModel.updateOne(
            { userId: user._id },
            { $set: { email } },
            { session: session ?? void 0 }
          )
        ]);
        await deps.audit.record({
          action: "user.updated",
          resourceType: "User",
          resourceId: String(user._id),
          actor: { userId },
          changes: diffFields({ email: user.email }, { email }),
          session
        });
        return updated;
      },
      { logger: deps.logger, label: "users.changeOwnEmail" }
    );
  }
  return {
    findById,
    findByEmail,
    findByIdentifier,
    loadPrincipal,
    permissionsFor,
    createStudent,
    createFaculty,
    updateStudent,
    updateFaculty,
    updateAccountStatus,
    updateAccountPermissions,
    resetPasswordByAdmin,
    getStudentById,
    getFacultyById,
    listStudents,
    listFaculty,
    listAccounts,
    updateOwnProfile,
    changeOwnEmail
  };
}
function isKnownPermission(value) {
  return isPermission(value);
}
var AccountsModel, STUDENT_PROJECTION, FACULTY_PROJECTION, USER_PROJECTION, STUDENT_POPULATE, FACULTY_POPULATE, ACCOUNT_SORT_FIELDS;
var init_users_service = __esm({
  "src/modules/users/users.service.ts"() {
    init_dist();
    init_password();
    init_tokens();
    init_app_error();
    init_mongo();
    init_audit_service();
    init_faculty_profile_model();
    init_student_profile_model();
    init_user_model();
    AccountsModel = UserModel;
    STUDENT_PROJECTION = "enrollmentNumber fullName email phone dateOfBirth guardianName guardianPhone photoUrl admissionYear departmentId programmeId batchId sectionId status createdAt updatedAt";
    FACULTY_PROJECTION = "employeeCode fullName email phone designation joiningDate photoUrl departmentId status createdAt updatedAt";
    USER_PROJECTION = "email name roles primaryRole status mustChangePassword permissionOverrides lastLoginAt failedLoginAttempts lockedUntil createdAt updatedAt";
    STUDENT_POPULATE = [
      { path: "programmeId", select: "code name", model: "Programme" },
      { path: "batchId", select: "code name", model: "Batch" },
      { path: "sectionId", select: "code name", model: "Section" },
      { path: "departmentId", select: "code name", model: "Department" }
    ];
    FACULTY_POPULATE = [
      { path: "departmentId", select: "code name", model: "Department" }
    ];
    ACCOUNT_SORT_FIELDS = /* @__PURE__ */ new Set([
      "createdAt",
      "updatedAt",
      "name",
      "email",
      "status",
      "lastLoginAt"
    ]);
  }
});

// src/modules/auth/session.middleware.ts
function readCookie(request, name) {
  const cookies = request.cookies;
  const value = cookies?.[name];
  return typeof value === "string" && value.length > 0 ? value : null;
}
function clearSessionCookies(response, env2) {
  response.clearCookie(env2.SESSION_COOKIE_NAME, { path: "/" });
  response.clearCookie(env2.CSRF_COOKIE_NAME, { path: "/" });
}
function setSessionCookies(response, env2, session, csrfToken) {
  const maxAgeMs = Math.max(0, session.expiresAt - Date.now());
  response.cookie(env2.SESSION_COOKIE_NAME, session.id, cookieOptions(env2, maxAgeMs));
  response.cookie(env2.CSRF_COOKIE_NAME, csrfToken, csrfCookieOptions(env2, maxAgeMs));
}
function buildSessionResponse(principal, session, csrfToken, degraded = false) {
  return {
    user: toSessionUserDto(principal),
    csrfToken,
    expiresAt: requireIso(session.expiresAt),
    degraded
  };
}
function createSessionMiddleware(deps) {
  const { env: env2, sessions } = deps;
  async function resolveSession(request, response) {
    const sessionId = readCookie(request, env2.SESSION_COOKIE_NAME);
    if (!sessionId) return { kind: "anonymous" };
    const session = await sessions.get(sessionId);
    if (!session) return { kind: "stale" };
    const account = await AccountsModel.findById(session.userId).select(
      "status tokenVersion mustChangePassword roles primaryRole"
    );
    if (!account || account.status !== "active" || account.tokenVersion !== session.tokenVersion) {
      await sessions.destroy(sessionId);
      return { kind: "stale" };
    }
    if (Date.now() - session.lastSeenAt >= RENEWAL_INTERVAL_MS) {
      const security = (await deps.settings.get()).security;
      const idleTtlSeconds = session.rememberMe ? security.rememberMeTimeoutDays * 24 * 60 * 60 : security.idleTimeoutMinutes * 60;
      const absoluteCeilingMs = session.rememberMe ? security.rememberMeTimeoutDays * 24 * 60 * 60 * 1e3 : security.absoluteTimeoutHours * 60 * 60 * 1e3;
      const renewed = await sessions.touch(
        session.id,
        idleTtlSeconds,
        session.createdAt + absoluteCeilingMs
      );
      if (!renewed) {
        return { kind: "stale" };
      }
      response.setHeader("X-Session-Renewed", "true");
    }
    const principal = {
      userId: session.userId,
      sessionId: session.id,
      roles: account.roles,
      primaryRole: account.primaryRole,
      permissions: session.permissions,
      tokenVersion: session.tokenVersion,
      mustChangePassword: account.mustChangePassword,
      accountStatus: account.status
    };
    return { kind: "authenticated", principal, session };
  }
  const authenticate = (request, response, next) => {
    const sid = readCookie(request, env2.SESSION_COOKIE_NAME);
    if (!sid) {
      next(unauthenticated());
      return;
    }
    void (async () => {
      const resolution = await resolveSession(request, response);
      if (resolution.kind === "authenticated") {
        request.auth = resolution.principal;
        next();
        return;
      }
      clearSessionCookies(response, env2);
      next(sessionExpired());
    })().catch(next);
  };
  const optionalAuth = (request, response, next) => {
    void (async () => {
      const resolution = await resolveSession(request, response);
      if (resolution.kind === "authenticated") {
        request.auth = resolution.principal;
        next();
        return;
      }
      if (resolution.kind === "stale") {
        clearSessionCookies(response, env2);
      }
      next();
    })().catch(next);
  };
  return { authenticate, optionalAuth };
}
var RENEWAL_INTERVAL_MS;
var init_session_middleware = __esm({
  "src/modules/auth/session.middleware.ts"() {
    init_app_error();
    init_security();
    init_serialisation();
    init_user_serialiser();
    init_users_service();
    RENEWAL_INTERVAL_MS = 6e4;
  }
});

// src/modules/assignments/faculty-assignment.model.ts
var faculty_assignment_model_exports = {};
__export(faculty_assignment_model_exports, {
  FacultyAssignmentModel: () => FacultyAssignmentModel
});
var facultyAssignmentSchemaDefinition, FacultyAssignmentModel;
var init_faculty_assignment_model = __esm({
  "src/modules/assignments/faculty-assignment.model.ts"() {
    init_schema_conventions();
    facultyAssignmentSchemaDefinition = new Schema(
      {
        courseOfferingId: { type: "ObjectId", ref: "CourseOffering", required: true },
        facultyUserId: { type: "ObjectId", ref: "User", required: true },
        departmentId: { type: "ObjectId", ref: "Department", required: true },
        role: { type: String, required: true, enum: ["primary", "co_faculty"], default: "primary" },
        assignedAt: { type: Date, required: true, default: () => /* @__PURE__ */ new Date() },
        assignedBy: { type: "ObjectId", ref: "User", default: null },
        isActive: { type: Boolean, required: true, default: true },
        endedAt: { type: Date, default: null },
        endedBy: { type: "ObjectId", ref: "User", default: null },
        endReason: { type: String, default: null, maxlength: 500 }
      },
      baseSchemaOptions
    );
    facultyAssignmentSchemaDefinition.index(
      { courseOfferingId: 1, role: 1 },
      { unique: true, partialFilterExpression: { isActive: true }, name: "uniq_active_role" }
    );
    facultyAssignmentSchemaDefinition.index({ facultyUserId: 1, isActive: 1 }, { name: "faculty_active" });
    facultyAssignmentSchemaDefinition.index({ courseOfferingId: 1, isActive: 1 }, { name: "offering_active" });
    facultyAssignmentSchemaDefinition.index({ departmentId: 1, isActive: 1 }, { name: "department_active" });
    FacultyAssignmentModel = model("FacultyAssignment", facultyAssignmentSchemaDefinition, COLLECTIONS.facultyAssignments);
  }
});

// src/modules/auth/authorization.middleware.ts
function requirePrincipal(request) {
  if (!request.auth) throw unauthenticated();
  return request.auth;
}
function createAuthorizationMiddleware() {
  function isAdministrator2(principal) {
    return principal.primaryRole === "admin" || hasPermission(principal.permissions, "settings:manage");
  }
  function assertPermission2(principal, ...permissions) {
    if (!hasPermission(principal.permissions, permissions)) {
      throw permissionDenied(permissions.join(", "));
    }
  }
  function assertAnyPermission(principal, ...permissions) {
    if (!hasAnyPermission(principal.permissions, permissions)) {
      throw permissionDenied(permissions.join(" or "));
    }
  }
  return {
    isAdministrator: isAdministrator2,
    assertPermission: assertPermission2,
    assertAnyPermission,
    requirePermission(...permissions) {
      return (request, _response, next) => {
        try {
          assertPermission2(requirePrincipal(request), ...permissions);
          next();
        } catch (error) {
          next(error);
        }
      };
    },
    requireAnyPermission(...permissions) {
      return (request, _response, next) => {
        try {
          assertAnyPermission(requirePrincipal(request), ...permissions);
          next();
        } catch (error) {
          next(error);
        }
      };
    },
    requireRole(...roles) {
      return (request, _response, next) => {
        try {
          const principal = requirePrincipal(request);
          if (!roles.includes(principal.primaryRole)) {
            throw permissionDenied(`this area is restricted to ${roles.join(", ")}`);
          }
          next();
        } catch (error) {
          next(error);
        }
      };
    }
  };
}
async function assertInstructorScope(deps, principal, courseOfferingId, options = {}) {
  if (options.allowAnyPermission && hasPermission(principal.permissions, options.allowAnyPermission) && (principal.primaryRole === "admin" || hasPermission(principal.permissions, "settings:manage"))) {
    return;
  }
  const { FacultyAssignmentModel: FacultyAssignmentModel2 } = await Promise.resolve().then(() => (init_faculty_assignment_model(), faculty_assignment_model_exports));
  const assignment = await FacultyAssignmentModel2.exists({
    courseOfferingId,
    facultyUserId: principal.userId,
    isActive: true
  });
  if (!assignment) throw scopeDenied();
}
var init_authorization_middleware = __esm({
  "src/modules/auth/authorization.middleware.ts"() {
    init_dist();
    init_app_error();
  }
});

// src/modules/auth/csrf.middleware.ts
function isCsrfExempt(method, path) {
  if (SAFE_METHODS.has(method.toUpperCase())) return true;
  return EXEMPT_PREFIXES.some((prefix) => path.startsWith(prefix));
}
function sessionIdFromCookie(request, cookieName) {
  const value = request.cookies?.[cookieName];
  return typeof value === "string" && value.length > 0 ? value : null;
}
function createCsrfMiddleware(env2) {
  return (request, _response, next) => {
    if (isCsrfExempt(request.method, request.path)) {
      next();
      return;
    }
    const sessionId = sessionIdFromCookie(request, env2.SESSION_COOKIE_NAME);
    if (!sessionId) {
      next();
      return;
    }
    const presented = request.headers[CSRF_HEADER];
    if (typeof presented !== "string" || presented.length === 0) {
      next(
        new AppError(
          "PERMISSION_DENIED",
          "The security token for this request is missing. Reload the page and try again.",
          { status: 403, details: { reason: "csrf_missing" } }
        )
      );
      return;
    }
    const expected = deriveCsrfToken(env2.SESSION_SECRET, sessionId);
    if (!timingSafeEqualString(expected, presented)) {
      next(
        new AppError(
          "PERMISSION_DENIED",
          "The security token for this request is invalid. Reload the page and try again.",
          { status: 403, details: { reason: "csrf_mismatch" } }
        )
      );
      return;
    }
    next();
  };
}
var EXEMPT_PREFIXES, SAFE_METHODS;
var init_csrf_middleware = __esm({
  "src/modules/auth/csrf.middleware.ts"() {
    init_dist();
    init_app_error();
    init_tokens();
    EXEMPT_PREFIXES = [
      "/auth/login",
      "/auth/logout",
      "/auth/password/forgot",
      "/auth/password/reset",
      "/health",
      "/metrics",
      "/openapi.json"
    ];
    SAFE_METHODS = /* @__PURE__ */ new Set(["GET", "HEAD", "OPTIONS"]);
  }
});

// src/container.ts
var container_exports = {};
__export(container_exports, {
  createContainer: () => createContainer
});
async function createContainer(options) {
  const { env: env2, logger: logger2 } = options;
  const overrides = options.overrides ?? {};
  const mongo = overrides.mongo ?? await connectMongo({ env: env2, logger: logger2 });
  let redisContext = null;
  let store;
  let cacheDegradedReason = null;
  if (overrides.redisStore) {
    store = overrides.redisStore;
  } else {
    try {
      redisContext = await connectRedis({ env: env2, logger: logger2 });
      store = new RedisStore(redisContext.client, env2.REDIS_COMMAND_TIMEOUT_MS);
    } catch (error) {
      if (env2.REDIS_REQUIRED) {
        await mongo.close();
        throw error;
      }
      cacheDegradedReason = error instanceof Error ? error.message : String(error);
      logger2.warn(
        { err: error },
        "Redis unavailable: starting with an in-process store. Sessions will not be shared between processes and rate limiting is per-instance. Set REDIS_REQUIRED=true to refuse startup instead."
      );
      store = new MemoryStore();
    }
  }
  const sessions = overrides.sessionStore ?? (redisContext ? new RedisSessionStore(store, env2.REDIS_KEY_PREFIX, logger2) : new MemorySessionStore());
  const metrics = overrides.metrics ?? createMetrics({ serviceName: env2.SERVICE_NAME });
  const passwordHasher = overrides.passwordHasher ?? createPasswordHasher(env2);
  const cache = new CacheService({
    store,
    prefix: `${env2.REDIS_KEY_PREFIX}:${env2.MONGODB_DB_NAME}`,
    enabled: env2.CACHE_ENABLED,
    ttlJitterRatio: env2.CACHE_TTL_JITTER_RATIO,
    logger: logger2
  });
  const rateLimiter = createRateLimiter({
    store,
    fallback: new MemoryStore(),
    prefix: `${env2.REDIS_KEY_PREFIX}:${env2.MONGODB_DB_NAME}`,
    logger: logger2,
    enabled: env2.RATE_LIMIT_ENABLED
  });
  const audit = createAuditService({ logger: logger2 });
  const settings = createSettingsService({
    invalidate: (plan) => {
      void cache.invalidate(plan);
    }
  });
  const { authenticate, optionalAuth } = createSessionMiddleware({
    env: env2,
    sessions,
    settings
  });
  const authorization = createAuthorizationMiddleware();
  const requireCsrf = createCsrfMiddleware(env2);
  const idempotency = createIdempotencyMiddleware({
    store,
    prefix: `${env2.REDIS_KEY_PREFIX}:${env2.MONGODB_DB_NAME}`,
    logger: logger2,
    ttlSeconds: 86400
  });
  const deps = {
    env: env2,
    logger: logger2,
    mongo,
    cache,
    metrics,
    audit,
    settings,
    rateLimiter,
    sessions,
    authenticate,
    optionalAuth,
    requirePermission: authorization.requirePermission,
    requireAnyPermission: authorization.requireAnyPermission,
    requireRole: authorization.requireRole,
    requireCsrf,
    idempotency
  };
  if (cacheDegradedReason) {
    logger2.warn({ reason: cacheDegradedReason }, "cache and session store are in-process");
  }
  return {
    deps,
    passwordHasher,
    async shutdown() {
      if (redisContext) await redisContext.close();
      await mongo.close();
    }
  };
}
var init_container = __esm({
  "src/container.ts"() {
    init_password();
    init_cache();
    init_memory_store();
    init_redis_store();
    init_metrics();
    init_mongo();
    init_client();
    init_rate_limit();
    init_idempotency();
    init_session_store();
    init_audit_service();
    init_settings_service();
    init_session_middleware();
    init_authorization_middleware();
    init_csrf_middleware();
  }
});

// src/infra/http/respond.ts
function sendSuccess(res, data, options = {}) {
  const body = options.meta ? { data, meta: options.meta } : { data };
  const cacheControl = options.cacheControl ?? "no-store";
  if (cacheControl) res.setHeader("Cache-Control", cacheControl);
  res.status(options.status ?? 200).json(body);
}
function sendPaginated(res, data, pagination, meta = {}) {
  sendSuccess(res, data, { meta: { ...meta, pagination } });
}
function sendCreated(res, data, meta) {
  sendSuccess(res, data, { status: 201, meta });
}
function buildErrorBody(error) {
  return { error };
}
var init_respond = __esm({
  "src/infra/http/respond.ts"() {
  }
});
function isDuplicateKeyError(error) {
  return typeof error === "object" && error !== null && error.code === 11e3;
}
function duplicateKeyToIssues(error) {
  const fields = Object.keys(error.keyPattern ?? error.keyValue ?? {});
  const humanised = fields.map((field) => field.replace(/\.\$?\w*$/, "").replace(/([A-Z])/g, " $1").toLowerCase());
  const issues = fields.map((field) => ({
    path: field,
    code: "duplicate",
    message: "This value already exists"
  }));
  const message = fields.length > 0 ? `A record with this ${humanised.join(" and ")} already exists` : "A record with these details already exists";
  return { issues, message };
}
function translateKnownError(error) {
  if (isDuplicateKeyError(error)) {
    const { issues, message } = duplicateKeyToIssues(error);
    return new AppError("DUPLICATE_RECORD", message, { issues });
  }
  if (error instanceof Error$1.ValidationError) {
    const issues = Object.entries(error.errors).map(([path, detail]) => ({
      path,
      code: detail.kind ?? "invalid",
      message: detail.message
    }));
    return new AppError("VALIDATION_FAILED", "Some values are not acceptable", { issues });
  }
  if (error instanceof Error$1.CastError) {
    return new AppError("VALIDATION_FAILED", "The request contains an invalid identifier", {
      issues: [{ path: error.path, code: "invalid_type", message: "Not a valid identifier" }]
    });
  }
  if (error instanceof Error$1.DocumentNotFoundError) {
    return new AppError("NOT_FOUND", "The record no longer exists");
  }
  if (error instanceof Error$1.StrictModeError) {
    return new AppError("INTERNAL_ERROR", "The request contained an unsupported field");
  }
  return null;
}
function createErrorHandler(options) {
  const { env: env2, logger: logger2 } = options;
  return function errorHandler(error, req, res, next) {
    if (res.headersSent) {
      next(error);
      return;
    }
    const requestId = getRequestId(req);
    const resolved = AppError.isAppError(error) ? error : translateKnownError(error);
    if (!resolved) {
      logger2.error(
        { ...serialiseError(error), requestId, method: req.method, url: req.originalUrl },
        "unhandled error"
      );
      const body2 = {
        code: "INTERNAL_ERROR",
        message: "Something went wrong. Quote the reference when contacting support.",
        requestId
      };
      res.status(500).json(buildErrorBody(body2));
      return;
    }
    const level = resolved.status >= 500 ? "error" : resolved.code === "RATE_LIMITED" || resolved.code === "INVALID_CREDENTIALS" ? "warn" : "debug";
    logger2[level](
      {
        ...serialiseError(error),
        requestId,
        code: resolved.code,
        status: resolved.status,
        method: req.method,
        route: req.route ? String(req.route.path) : req.path
      },
      resolved.message
    );
    const body = {
      code: resolved.code,
      message: resolved.message,
      ...resolved.issues && resolved.issues.length > 0 ? { issues: resolved.issues.map((issue) => ({ ...issue })) } : {},
      requestId,
      ...resolved.details ? { details: { ...resolved.details } } : {}
    };
    if (resolved.code === "RATE_LIMITED") {
      const retryAfter = resolved.details?.["retryAfterSeconds"];
      if (typeof retryAfter === "number") res.setHeader("Retry-After", String(retryAfter));
    }
    if (resolved.code === "SESSION_EXPIRED" || resolved.code === "SESSION_INVALID") {
      res.clearCookie(env2.SESSION_COOKIE_NAME, { path: "/" });
      res.clearCookie(env2.CSRF_COOKIE_NAME, { path: "/" });
    }
    res.status(resolved.status).json(buildErrorBody(body));
  };
}
function notFoundHandler() {
  return (req, res) => {
    const body = {
      code: "NOT_FOUND",
      message: `No endpoint matches ${req.method} ${req.path}`,
      requestId: getRequestId(req)
    };
    res.status(404).json(buildErrorBody(body));
  };
}
var init_error_handler = __esm({
  "src/infra/http/error-handler.ts"() {
    init_app_error();
    init_logger();
    init_request_context();
    init_respond();
  }
});
var courseSchemaDefinition, CourseModel;
var init_course_model = __esm({
  "src/modules/courses/course.model.ts"() {
    init_schema_conventions();
    courseSchemaDefinition = new Schema(
      {
        code: {
          type: String,
          required: true,
          trim: true,
          uppercase: true,
          minlength: 2,
          maxlength: 24
        },
        title: { type: String, required: true, trim: true, minlength: 2, maxlength: 200 },
        description: { type: String, default: null, trim: true, maxlength: 2e3 },
        departmentId: { type: "ObjectId", ref: "Department", required: true },
        credits: { type: Number, required: true, min: 0, max: 30 },
        courseType: {
          type: String,
          required: true,
          enum: ["theory", "practical", "project", "tutorial"],
          default: "theory"
        },
        contactHoursPerWeek: { type: Number, default: null, min: 0, max: 40 },
        ...archiveFields,
        ...actorFields
      },
      baseSchemaOptions
    );
    courseSchemaDefinition.index({ code: 1 }, { unique: true, name: "uniq_code" });
    courseSchemaDefinition.index({ departmentId: 1, status: 1 }, { name: "department_status" });
    courseSchemaDefinition.index(
      { title: "text", code: "text" },
      { name: "course_text", weights: { code: 10, title: 5 } }
    );
    CourseModel = model("Course", courseSchemaDefinition, COLLECTIONS.courses);
  }
});

// src/modules/courses/course-offering.model.ts
var course_offering_model_exports = {};
__export(course_offering_model_exports, {
  CourseOfferingModel: () => CourseOfferingModel
});
var assessmentComponentSchemaDefinition, assessmentSchemeEmbeddedSchema, courseOfferingSchemaDefinition, CourseOfferingModel;
var init_course_offering_model = __esm({
  "src/modules/courses/course-offering.model.ts"() {
    init_schema_conventions();
    assessmentComponentSchemaDefinition = new Schema(
      {
        key: { type: String, required: true, trim: true, maxlength: 40 },
        type: { type: String, required: true, enum: ["ct1", "ct2", "assignment"] },
        label: { type: String, required: true, trim: true, maxlength: 60 },
        weightagePercent: { type: Number, required: true, min: 0, max: 100 },
        defaultMaxMarks: { type: Number, required: true, min: 0.01, max: 1e3 },
        requiredCount: { type: Number, required: true, min: 1, max: 50, default: 1 },
        bestOfCount: { type: Number, default: null, min: 1, max: 50 },
        missingTreatment: {
          type: String,
          required: true,
          enum: ["zero", "exclude"],
          default: "zero"
        },
        requireComplete: { type: Boolean, required: true, default: false }
      },
      { _id: false, versionKey: false }
    );
    assessmentSchemeEmbeddedSchema = new Schema(
      {
        components: {
          type: [assessmentComponentSchemaDefinition],
          required: true,
          validate: {
            validator: (value) => Array.isArray(value) && value.length > 0,
            message: "An assessment scheme needs at least one component"
          }
        },
        rounding: { type: String, required: true, enum: ["none", "half_up", "floor"], default: "half_up" },
        roundingPrecision: { type: Number, required: true, min: 0, max: 2, default: 2 },
        requireAllComponentsPublished: { type: Boolean, required: true, default: false }
      },
      { _id: false, versionKey: false }
    );
    courseOfferingSchemaDefinition = new Schema(
      {
        courseId: { type: "ObjectId", ref: "Course", required: true },
        termId: { type: "ObjectId", ref: "AcademicTerm", required: true },
        sectionId: { type: "ObjectId", ref: "Section", required: true },
        programmeId: { type: "ObjectId", ref: "Programme", required: true },
        batchId: { type: "ObjectId", ref: "Batch", required: true },
        departmentId: { type: "ObjectId", ref: "Department", required: true },
        mode: {
          type: String,
          required: true,
          enum: ["lecture", "lab", "tutorial", "project"],
          default: "lecture"
        },
        credits: { type: Number, required: true, min: 0, max: 30 },
        assessmentSchemeOverride: { type: assessmentSchemeEmbeddedSchema, default: null },
        attendancePolicyOverrideId: { type: "ObjectId", ref: "AttendancePolicy", default: null },
        enrolledCount: { type: Number, required: true, default: 0, min: 0 },
        ...archiveFields,
        ...actorFields
      },
      baseSchemaOptions
    );
    courseOfferingSchemaDefinition.index(
      { courseId: 1, termId: 1, sectionId: 1, mode: 1 },
      { unique: true, name: "uniq_course_term_section_mode" }
    );
    courseOfferingSchemaDefinition.index({ termId: 1, status: 1, createdAt: -1 }, { name: "term_status_created" });
    courseOfferingSchemaDefinition.index({ sectionId: 1, termId: 1 }, { name: "section_term" });
    courseOfferingSchemaDefinition.index({ courseId: 1, termId: -1 }, { name: "course_term" });
    CourseOfferingModel = model("CourseOffering", courseOfferingSchemaDefinition, COLLECTIONS.courseOfferings);
  }
});

// src/modules/academic/academic.model.ts
var academic_model_exports = {};
__export(academic_model_exports, {
  AcademicTermModel: () => AcademicTermModel,
  AcademicYearModel: () => AcademicYearModel,
  BatchModel: () => BatchModel,
  DepartmentModel: () => DepartmentModel,
  ProgrammeModel: () => ProgrammeModel,
  SectionModel: () => SectionModel
});
var departmentSchemaDefinition, DepartmentModel, programmeSchemaDefinition, ProgrammeModel, academicYearSchemaDefinition, AcademicYearModel, academicTermSchemaDefinition, AcademicTermModel, batchSchemaDefinition, BatchModel, sectionSchemaDefinition, SectionModel;
var init_academic_model = __esm({
  "src/modules/academic/academic.model.ts"() {
    init_schema_conventions();
    departmentSchemaDefinition = new Schema(
      {
        code: {
          type: String,
          required: true,
          trim: true,
          uppercase: true,
          minlength: 2,
          maxlength: 16
        },
        name: { type: String, required: true, trim: true, minlength: 3, maxlength: 160 },
        shortName: { type: String, default: null, trim: true, maxlength: 40 },
        headFacultyId: { type: "ObjectId", ref: "User", default: null },
        ...archiveFields,
        ...actorFields
      },
      baseSchemaOptions
    );
    departmentSchemaDefinition.index({ code: 1 }, { unique: true, name: "uniq_code" });
    departmentSchemaDefinition.index({ status: 1, name: 1 }, { name: "status_name" });
    DepartmentModel = model("Department", departmentSchemaDefinition, COLLECTIONS.departments);
    programmeSchemaDefinition = new Schema(
      {
        code: {
          type: String,
          required: true,
          trim: true,
          uppercase: true,
          minlength: 2,
          maxlength: 24
        },
        name: { type: String, required: true, trim: true, minlength: 3, maxlength: 160 },
        shortName: { type: String, default: null, trim: true, maxlength: 40 },
        departmentId: { type: "ObjectId", ref: "Department", required: true },
        durationYears: { type: Number, required: true, min: 1, max: 8 },
        totalTerms: { type: Number, default: null, min: 1, max: 16 },
        ...archiveFields,
        ...actorFields
      },
      baseSchemaOptions
    );
    programmeSchemaDefinition.index({ code: 1 }, { unique: true, name: "uniq_code" });
    programmeSchemaDefinition.index({ departmentId: 1, status: 1 }, { name: "department_status" });
    ProgrammeModel = model("Programme", programmeSchemaDefinition, COLLECTIONS.programmes);
    academicYearSchemaDefinition = new Schema(
      {
        code: { type: String, required: true, trim: true, minlength: 4, maxlength: 16 },
        name: { type: String, required: true, trim: true, minlength: 4, maxlength: 60 },
        startDate: { type: String, required: true, match: /^\d{4}-\d{2}-\d{2}$/ },
        endDate: { type: String, required: true, match: /^\d{4}-\d{2}-\d{2}$/ },
        isCurrent: { type: Boolean, required: true, default: false },
        ...archiveFields
      },
      baseSchemaOptions
    );
    academicYearSchemaDefinition.index({ code: 1 }, { unique: true, name: "uniq_code" });
    academicYearSchemaDefinition.index(
      { isCurrent: 1 },
      { unique: true, partialFilterExpression: { isCurrent: true }, name: "uniq_current" }
    );
    academicYearSchemaDefinition.index({ startDate: -1 }, { name: "start_desc" });
    AcademicYearModel = model("AcademicYear", academicYearSchemaDefinition, COLLECTIONS.academicYears);
    academicTermSchemaDefinition = new Schema(
      {
        academicYearId: { type: "ObjectId", ref: "AcademicYear", required: true },
        code: { type: String, required: true, trim: true, minlength: 2, maxlength: 24 },
        name: { type: String, required: true, trim: true, minlength: 2, maxlength: 80 },
        sequence: { type: Number, required: true, min: 1, max: 12 },
        startDate: { type: String, required: true, match: /^\d{4}-\d{2}-\d{2}$/ },
        endDate: { type: String, required: true, match: /^\d{4}-\d{2}-\d{2}$/ },
        isCurrent: { type: Boolean, required: true, default: false },
        ...archiveFields
      },
      baseSchemaOptions
    );
    academicTermSchemaDefinition.index(
      { academicYearId: 1, code: 1 },
      { unique: true, name: "uniq_year_code" }
    );
    academicTermSchemaDefinition.index(
      { isCurrent: 1 },
      { unique: true, partialFilterExpression: { isCurrent: true }, name: "uniq_current" }
    );
    academicTermSchemaDefinition.index({ academicYearId: 1, sequence: 1 }, { name: "year_sequence" });
    AcademicTermModel = model("AcademicTerm", academicTermSchemaDefinition, COLLECTIONS.academicTerms);
    batchSchemaDefinition = new Schema(
      {
        code: { type: String, required: true, trim: true, minlength: 2, maxlength: 32 },
        name: { type: String, required: true, trim: true, minlength: 2, maxlength: 80 },
        programmeId: { type: "ObjectId", ref: "Programme", required: true },
        admissionYear: { type: Number, required: true, min: 1900, max: 2200 },
        expectedGraduationYear: { type: Number, default: null, min: 1900, max: 2300 },
        ...archiveFields
      },
      baseSchemaOptions
    );
    batchSchemaDefinition.index({ code: 1 }, { unique: true, name: "uniq_code" });
    batchSchemaDefinition.index(
      { programmeId: 1, admissionYear: 1 },
      { unique: true, name: "uniq_programme_intake" }
    );
    BatchModel = model("Batch", batchSchemaDefinition, COLLECTIONS.batches);
    sectionSchemaDefinition = new Schema(
      {
        batchId: { type: "ObjectId", ref: "Batch", required: true },
        code: { type: String, required: true, trim: true, minlength: 1, maxlength: 32 },
        name: { type: String, required: true, trim: true, minlength: 1, maxlength: 60 },
        capacity: { type: Number, default: null, min: 1, max: 2e3 },
        advisorFacultyId: { type: "ObjectId", ref: "User", default: null },
        programmeId: { type: "ObjectId", ref: "Programme", required: true },
        ...archiveFields
      },
      baseSchemaOptions
    );
    sectionSchemaDefinition.index({ batchId: 1, code: 1 }, { unique: true, name: "uniq_batch_code" });
    sectionSchemaDefinition.index({ programmeId: 1, status: 1 }, { name: "programme_status" });
    sectionSchemaDefinition.index({ advisorFacultyId: 1 }, { name: "advisor" });
    SectionModel = model("Section", sectionSchemaDefinition, COLLECTIONS.sections);
  }
});

// src/modules/academic/academic.serialiser.ts
function toFacultyRef(value) {
  if (!value || typeof value !== "object") return null;
  const doc = value;
  const id = toId(doc._id ?? value);
  if (!id) return null;
  const code = typeof doc.employeeCode === "string" ? doc.employeeCode : typeof doc.code === "string" ? doc.code : id.slice(-6).toUpperCase();
  const name = typeof doc.fullName === "string" ? doc.fullName : typeof doc.name === "string" ? doc.name : "";
  return { id, code, name };
}
function named(value) {
  return toNamedRef(value);
}
function serialiseDepartment(doc) {
  return {
    id: toId(doc._id),
    code: doc.code,
    name: doc.name,
    shortName: doc.shortName ?? null,
    head: toFacultyRef(doc.headFacultyId),
    status: doc.status,
    createdAt: requireIso(doc.createdAt),
    updatedAt: requireIso(doc.updatedAt)
  };
}
function serialiseProgramme(doc) {
  return {
    id: toId(doc._id),
    code: doc.code,
    name: doc.name,
    shortName: doc.shortName ?? null,
    department: named(doc.departmentId),
    durationYears: doc.durationYears,
    totalTerms: doc.totalTerms ?? null,
    status: doc.status,
    createdAt: requireIso(doc.createdAt),
    updatedAt: requireIso(doc.updatedAt)
  };
}
function serialiseAcademicYear(doc) {
  return {
    id: toId(doc._id),
    code: doc.code,
    name: doc.name,
    startDate: toCalendarDate(doc.startDate) ?? String(doc.startDate),
    endDate: toCalendarDate(doc.endDate) ?? String(doc.endDate),
    isCurrent: doc.isCurrent,
    status: doc.status,
    createdAt: requireIso(doc.createdAt),
    updatedAt: requireIso(doc.updatedAt)
  };
}
function serialiseAcademicTerm(doc) {
  return {
    id: toId(doc._id),
    code: doc.code,
    name: doc.name,
    academicYear: named(doc.academicYearId),
    sequence: doc.sequence,
    startDate: toCalendarDate(doc.startDate) ?? String(doc.startDate),
    endDate: toCalendarDate(doc.endDate) ?? String(doc.endDate),
    isCurrent: doc.isCurrent,
    status: doc.status,
    createdAt: requireIso(doc.createdAt),
    updatedAt: requireIso(doc.updatedAt)
  };
}
function serialiseBatch(doc) {
  return {
    id: toId(doc._id),
    code: doc.code,
    name: doc.name,
    programme: named(doc.programmeId),
    admissionYear: doc.admissionYear,
    expectedGraduationYear: doc.expectedGraduationYear ?? null,
    status: doc.status,
    createdAt: requireIso(doc.createdAt),
    updatedAt: requireIso(doc.updatedAt)
  };
}
function serialiseSection(doc, studentCount = 0) {
  return {
    id: toId(doc._id),
    code: doc.code,
    name: doc.name,
    batch: named(doc.batchId),
    programme: named(doc.programmeId),
    capacity: doc.capacity ?? null,
    advisor: toFacultyRef(doc.advisorFacultyId),
    studentCount,
    status: doc.status,
    createdAt: requireIso(doc.createdAt),
    updatedAt: requireIso(doc.updatedAt)
  };
}
var init_academic_serialiser = __esm({
  "src/modules/academic/academic.serialiser.ts"() {
    init_serialisation();
  }
});
function withSession(session, options) {
  return session ? { ...options, session } : options;
}
function isDuplicateKeyError2(error) {
  return typeof error === "object" && error !== null && (error.code === 11e3 || error.code === 11001);
}
function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
function textOf(record, key) {
  const value = record[key];
  return typeof value === "string" ? value : "";
}
function createAcademicService(deps) {
  const { logger: logger2, mongo } = deps;
  async function countStudentsPerSection(sectionIds) {
    const counts = /* @__PURE__ */ new Map();
    if (sectionIds.length === 0) return counts;
    const rows = await StudentProfileModel.aggregate([
      { $match: { sectionId: { $in: oidList(sectionIds) }, status: "active" } },
      { $group: { _id: "$sectionId", count: { $sum: 1 } } }
    ]);
    for (const row of rows) counts.set(toId(row._id), row.count);
    return counts;
  }
  async function assertSectionBelongsToBatch(sectionId, batchId) {
    const section = await SectionModel.findById(sectionId).select("batchId code").lean();
    if (!section) throw referentialIntegrity(`Section ${sectionId} does not exist`);
    if (toId(section.batchId) !== batchId) {
      throw referentialIntegrity(
        `Section ${section.code} belongs to a different batch; a section cannot be moved between batches`
      );
    }
  }
  async function assertTermBelongsToYear(termId, academicYearId) {
    const term = await AcademicTermModel.findById(termId).select("academicYearId code").lean();
    if (!term) throw referentialIntegrity(`Academic term ${termId} does not exist`);
    if (toId(term.academicYearId) !== academicYearId) {
      throw referentialIntegrity(`Academic term ${term.code} does not belong to the selected academic year`);
    }
  }
  async function assertUserExists(userId, what) {
    const exists = await UserModel.exists({ _id: new Types.ObjectId(userId), status: "active" });
    if (!exists) throw referentialIntegrity(`The selected ${what} account does not exist or is not active`);
  }
  async function assertDepartmentExists(departmentId) {
    const exists = await DepartmentModel.exists({
      _id: new Types.ObjectId(departmentId),
      status: "active"
    });
    if (!exists) throw referentialIntegrity("The selected department does not exist or has been archived");
  }
  async function assertProgrammeExists(programmeId) {
    const exists = await ProgrammeModel.exists({
      _id: new Types.ObjectId(programmeId),
      status: "active"
    });
    if (!exists) throw referentialIntegrity("The selected programme does not exist or has been archived");
  }
  async function assertBatchExists(batchId) {
    const exists = await BatchModel.exists({ _id: new Types.ObjectId(batchId), status: "active" });
    if (!exists) throw referentialIntegrity("The selected batch does not exist or has been archived");
  }
  async function assertAcademicYearExists(academicYearId) {
    const exists = await AcademicYearModel.exists({
      _id: new Types.ObjectId(academicYearId),
      status: "active"
    });
    if (!exists) throw referentialIntegrity("The selected academic year does not exist or has been archived");
  }
  async function ensureSingleCurrent(kind, id, session) {
    const model24 = asModel(kind === "academicYear" ? AcademicYearModel : AcademicTermModel);
    const target = new Types.ObjectId(id);
    await model24.updateMany(
      { isCurrent: true, _id: { $ne: target } },
      { $set: { isCurrent: false } },
      withSession(session, {})
    );
    await model24.updateOne({ _id: target }, { $set: { isCurrent: true } }, withSession(session, {}));
  }
  function buildFilter(kind, query) {
    const config = KIND_CONFIG[kind];
    const filter = {};
    if (query.status) filter["status"] = query.status;
    for (const field of config.filterFields) {
      const value = query[field];
      if (typeof value === "string" && value.length > 0) {
        filter[field] = new Types.ObjectId(value);
      }
    }
    if (query.search) {
      const term = escapeRegex(query.search);
      filter["$or"] = [
        { code: { $regex: term, $options: "i" } },
        { name: { $regex: term, $options: "i" } }
      ];
    }
    return filter;
  }
  function resolveSort(kind, query) {
    const config = KIND_CONFIG[kind];
    if (!query.sortBy) return config.defaultSort;
    if (!config.sortable.includes(query.sortBy)) {
      throw validationError(`\u201C${query.sortBy}\u201D is not a sortable field`, [
        { path: "sortBy", code: "invalid_enum_value", message: "Choose a supported sort field" }
      ]);
    }
    return { [query.sortBy]: query.sortDir === "asc" ? 1 : -1 };
  }
  async function attachStudentCounts(kind, docs) {
    if (kind !== "section") return /* @__PURE__ */ new Map();
    return countStudentsPerSection(docs.map((doc) => toId(doc["_id"])));
  }
  function serialiseDocs(kind, docs, counts) {
    const config = KIND_CONFIG[kind];
    return docs.map((doc) => config.serialise(doc, counts.get(toId(doc["_id"])) ?? 0));
  }
  async function loadOne(kind, id) {
    const config = KIND_CONFIG[kind];
    let query = config.model.findById(id);
    for (const spec of config.populate) query = query.populate(spec.path, spec.select);
    const doc = await query.lean();
    if (!doc) throw notFound(config.label, id);
    return doc;
  }
  async function list(kind, query) {
    const config = KIND_CONFIG[kind];
    const filter = buildFilter(kind, query);
    const sort = resolveSort(kind, query);
    const skip = (query.page - 1) * query.pageSize;
    let findQuery = config.model.find(filter).sort(sort).skip(skip).limit(query.pageSize);
    for (const spec of config.populate) findQuery = findQuery.populate(spec.path, spec.select);
    const [docs, total] = await Promise.all([
      findQuery.lean(),
      config.model.countDocuments(filter)
    ]);
    const counts = await attachStudentCounts(kind, docs);
    return { items: serialiseDocs(kind, docs, counts), total };
  }
  async function get(kind, id) {
    const doc = await loadOne(kind, id);
    const counts = await attachStudentCounts(kind, [doc]);
    return serialiseDocs(kind, [doc], counts)[0];
  }
  async function findDependants(kind, id) {
    const oid2 = new Types.ObjectId(id);
    const dependants = [];
    if (kind === "department") {
      const [programmes, courses, offerings] = await Promise.all([
        ProgrammeModel.countDocuments({ departmentId: oid2, status: "active" }),
        CourseModel.countDocuments({ departmentId: oid2, status: "active" }),
        CourseOfferingModel.countDocuments({ departmentId: oid2, status: "active" })
      ]);
      dependants.push(
        { description: "active programmes", count: programmes },
        { description: "active courses", count: courses },
        { description: "active course offerings", count: offerings }
      );
      if (programmes > 0) {
        const programmeIds = await ProgrammeModel.find({ departmentId: oid2, status: "active" }).select("_id").lean();
        dependants.push({
          description: "active students",
          count: await StudentProfileModel.countDocuments({
            programmeId: { $in: programmeIds.map((row) => row._id) },
            status: "active"
          })
        });
      }
    }
    if (kind === "programme") {
      const [batches, offerings, students] = await Promise.all([
        BatchModel.countDocuments({ programmeId: oid2, status: "active" }),
        CourseOfferingModel.countDocuments({ programmeId: oid2, status: "active" }),
        StudentProfileModel.countDocuments({ programmeId: oid2, status: "active" })
      ]);
      dependants.push(
        { description: "active batches", count: batches },
        { description: "active course offerings", count: offerings },
        { description: "active students", count: students }
      );
    }
    if (kind === "batch") {
      const [sections, students] = await Promise.all([
        SectionModel.countDocuments({ batchId: oid2, status: "active" }),
        StudentProfileModel.countDocuments({ batchId: oid2, status: "active" })
      ]);
      dependants.push(
        { description: "active sections", count: sections },
        { description: "active students", count: students }
      );
    }
    if (kind === "section") {
      const [offerings, students] = await Promise.all([
        CourseOfferingModel.countDocuments({ sectionId: oid2, status: "active" }),
        StudentProfileModel.countDocuments({ sectionId: oid2, status: "active" })
      ]);
      dependants.push(
        { description: "active course offerings", count: offerings },
        { description: "active students", count: students }
      );
    }
    if (kind === "academicYear") {
      dependants.push({
        description: "active academic terms",
        count: await AcademicTermModel.countDocuments({ academicYearId: oid2, status: "active" })
      });
    }
    if (kind === "academicTerm") {
      dependants.push({
        description: "active course offerings",
        count: await CourseOfferingModel.countDocuments({ termId: oid2, status: "active" })
      });
    }
    return dependants.filter((entry) => entry.count > 0);
  }
  async function assertArchivable(kind, id, label) {
    const dependants = await findDependants(kind, id);
    if (dependants.length === 0) return;
    const detail = dependants.map((entry) => `${entry.count} ${entry.description}`).join(", ");
    throw referentialIntegrity(
      `Cannot archive ${KIND_CONFIG[kind].label.toLowerCase()} ${label} while it still has ${detail}. Archive or reassign those records first.`
    );
  }
  function auditKind(kind, action) {
    return {
      action,
      resourceType: KIND_CONFIG[kind].auditResourceType
    };
  }
  async function create(kind, input, actorUserId) {
    const createdId = await withTransaction(
      mongo,
      async (session) => {
        let document;
        switch (kind) {
          case "department": {
            const value = input;
            if (value.headFacultyId) await assertUserExists(value.headFacultyId, "faculty");
            document = {
              code: value.code,
              name: value.name,
              shortName: value.shortName ?? null,
              headFacultyId: value.headFacultyId ?? null,
              createdBy: actorUserId,
              updatedBy: actorUserId
            };
            break;
          }
          case "programme": {
            const value = input;
            await assertDepartmentExists(value.departmentId);
            document = {
              code: value.code,
              name: value.name,
              shortName: value.shortName ?? null,
              departmentId: new Types.ObjectId(value.departmentId),
              durationYears: value.durationYears,
              totalTerms: value.totalTerms ?? null,
              createdBy: actorUserId,
              updatedBy: actorUserId
            };
            break;
          }
          case "academicYear": {
            const value = input;
            if (value.startDate >= value.endDate) {
              throw validationError("The end date must be after the start date", [
                { path: "endDate", code: "custom", message: "The end date must be after the start date" }
              ]);
            }
            document = {
              code: value.code,
              name: value.name,
              startDate: value.startDate,
              endDate: value.endDate,
              isCurrent: value.isCurrent
            };
            break;
          }
          case "academicTerm": {
            const value = input;
            await assertAcademicYearExists(value.academicYearId);
            if (value.startDate >= value.endDate) {
              throw validationError("The end date must be after the start date", [
                { path: "endDate", code: "custom", message: "The end date must be after the start date" }
              ]);
            }
            document = {
              academicYearId: new Types.ObjectId(value.academicYearId),
              code: value.code,
              name: value.name,
              sequence: value.sequence,
              startDate: value.startDate,
              endDate: value.endDate,
              isCurrent: value.isCurrent
            };
            break;
          }
          case "batch": {
            const value = input;
            await assertProgrammeExists(value.programmeId);
            document = {
              code: value.code,
              name: value.name,
              programmeId: new Types.ObjectId(value.programmeId),
              admissionYear: value.admissionYear,
              expectedGraduationYear: value.expectedGraduationYear ?? null
            };
            break;
          }
          case "section": {
            const value = input;
            await assertBatchExists(value.batchId);
            if (value.advisorFacultyId) await assertUserExists(value.advisorFacultyId, "faculty");
            const batch = await BatchModel.findById(value.batchId).select("programmeId").lean();
            if (!batch) throw referentialIntegrity("The selected batch no longer exists");
            document = {
              batchId: new Types.ObjectId(value.batchId),
              code: value.code,
              name: value.name,
              capacity: value.capacity ?? null,
              advisorFacultyId: value.advisorFacultyId ?? null,
              programmeId: batch.programmeId
            };
            break;
          }
        }
        const config = KIND_CONFIG[kind];
        let created;
        try {
          const inserted = session ? await config.model.create([document], { session }) : await config.model.create(document);
          const row = Array.isArray(inserted) ? inserted[0] : inserted;
          created = row.toObject();
        } catch (error) {
          if (isDuplicateKeyError2(error)) {
            throw duplicateRecord(`${config.label} already exists with this code or combination`);
          }
          throw error;
        }
        if (kind === "academicYear" || kind === "academicTerm") {
          if (document["isCurrent"] === true) {
            await ensureSingleCurrent(kind, toId(created["_id"]), session);
          }
        }
        await deps.audit.record({
          ...auditKind(kind, "academic_structure.created"),
          resourceId: toId(created["_id"]),
          resourceLabel: String(textOf(created, "code")),
          actor: { userId: actorUserId },
          changes: diffFields({}, document),
          session
        });
        return toId(created["_id"]);
      },
      { logger: logger2, label: `academic.create.${kind}` }
    );
    await deps.cache.invalidate({ groups: [CACHE_GROUPS.academicStructure, CACHE_GROUPS.users] });
    return get(kind, createdId);
  }
  async function update(kind, id, input, actorUserId) {
    await withTransaction(
      mongo,
      async (session) => {
        const config = KIND_CONFIG[kind];
        const before = await config.model.findById(id).lean();
        if (!before) throw notFound(config.label, id);
        const patch = {};
        const assign = (field, value) => {
          if (value !== void 0) patch[field] = value;
        };
        switch (kind) {
          case "department": {
            const value = input;
            if (value.headFacultyId) await assertUserExists(value.headFacultyId, "faculty");
            assign("code", value.code);
            assign("name", value.name);
            assign("shortName", value.shortName);
            assign("headFacultyId", value.headFacultyId);
            break;
          }
          case "programme": {
            const value = input;
            if (value.departmentId) await assertDepartmentExists(value.departmentId);
            assign("code", value.code);
            assign("name", value.name);
            assign("shortName", value.shortName);
            assign("departmentId", value.departmentId && new Types.ObjectId(value.departmentId));
            assign("durationYears", value.durationYears);
            assign("totalTerms", value.totalTerms);
            break;
          }
          case "academicYear": {
            const value = input;
            assign("code", value.code);
            assign("name", value.name);
            assign("startDate", value.startDate);
            assign("endDate", value.endDate);
            if (value.isCurrent === true) patch["isCurrent"] = true;
            const startDate = patch["startDate"] ?? before["startDate"];
            const endDate = patch["endDate"] ?? before["endDate"];
            if (startDate >= endDate) {
              throw validationError("The end date must be after the start date", [
                { path: "endDate", code: "custom", message: "The end date must be after the start date" }
              ]);
            }
            break;
          }
          case "academicTerm": {
            const value = input;
            assign("code", value.code);
            assign("name", value.name);
            assign("sequence", value.sequence);
            assign("startDate", value.startDate);
            assign("endDate", value.endDate);
            if (value.isCurrent === true) patch["isCurrent"] = true;
            const startDate = patch["startDate"] ?? before["startDate"];
            const endDate = patch["endDate"] ?? before["endDate"];
            if (startDate >= endDate) {
              throw validationError("The end date must be after the start date", [
                { path: "endDate", code: "custom", message: "The end date must be after the start date" }
              ]);
            }
            break;
          }
          case "batch": {
            const value = input;
            if (value.programmeId) await assertProgrammeExists(value.programmeId);
            assign("code", value.code);
            assign("name", value.name);
            assign("programmeId", value.programmeId && new Types.ObjectId(value.programmeId));
            assign("admissionYear", value.admissionYear);
            assign("expectedGraduationYear", value.expectedGraduationYear);
            break;
          }
          case "section": {
            const value = input;
            if (value.advisorFacultyId) await assertUserExists(value.advisorFacultyId, "faculty");
            assign("code", value.code);
            assign("name", value.name);
            assign("capacity", value.capacity);
            assign("advisorFacultyId", value.advisorFacultyId);
            break;
          }
        }
        if (Object.keys(patch).length === 0) {
          return;
        }
        if (kind === "department" || kind === "programme") patch["updatedBy"] = actorUserId;
        let updated;
        try {
          updated = await config.model.findByIdAndUpdate(id, { $set: patch }, withSession(session, { new: true, runValidators: true })).lean();
        } catch (error) {
          if (isDuplicateKeyError2(error)) {
            throw duplicateRecord(`${config.label} already exists with this code or combination`);
          }
          throw error;
        }
        if (!updated) throw notFound(config.label, id);
        if ((kind === "academicYear" || kind === "academicTerm") && patch["isCurrent"] === true) {
          await ensureSingleCurrent(kind, id, session);
        }
        await deps.audit.record({
          ...auditKind(kind, "academic_structure.updated"),
          resourceId: id,
          resourceLabel: String(textOf(updated, "code")),
          actor: { userId: actorUserId },
          changes: diffFields(before, patch),
          session
        });
      },
      { logger: logger2, label: `academic.update.${kind}` }
    );
    await deps.cache.invalidate({ groups: [CACHE_GROUPS.academicStructure, CACHE_GROUPS.users] });
    return get(kind, id);
  }
  async function archive(kind, id, reason, actorUserId) {
    await withTransaction(
      mongo,
      async (session) => {
        const config = KIND_CONFIG[kind];
        const before = await config.model.findById(id).lean();
        if (!before) throw notFound(config.label, id);
        if (before["status"] === "archived") return;
        await assertArchivable(kind, id, String(textOf(before, "code") || id));
        const patch = {
          status: "archived",
          archivedAt: /* @__PURE__ */ new Date(),
          archivedBy: actorUserId ? new Types.ObjectId(actorUserId) : null,
          archiveReason: reason,
          ...kind === "department" || kind === "programme" ? { updatedBy: actorUserId } : {}
        };
        await config.model.updateOne({ _id: new Types.ObjectId(id) }, { $set: patch }, withSession(session, {}));
        await deps.audit.record({
          ...auditKind(kind, "academic_structure.archived"),
          resourceId: id,
          resourceLabel: String(textOf(before, "code")),
          actor: { userId: actorUserId },
          reason,
          changes: diffFields(before, patch),
          session
        });
      },
      { logger: logger2, label: `academic.archive.${kind}` }
    );
    await deps.cache.invalidate({ groups: [CACHE_GROUPS.academicStructure, CACHE_GROUPS.users] });
    return get(kind, id);
  }
  async function loadStructureTree() {
    const baseSelect = "code name status createdAt updatedAt";
    const [departments, programmes, academicYears, academicTerms, batches, sections, currentTerm] = await Promise.all([
      DepartmentModel.find({}).select(`${baseSelect} shortName headFacultyId`).populate("headFacultyId", "name email").lean(),
      ProgrammeModel.find({}).select(`${baseSelect} shortName departmentId durationYears totalTerms`).populate("departmentId", "code name").sort({ name: 1 }).lean(),
      AcademicYearModel.find({}).select(`${baseSelect} startDate endDate isCurrent`).sort({ startDate: -1 }).lean(),
      AcademicTermModel.find({}).select(`${baseSelect} academicYearId sequence startDate endDate isCurrent`).populate("academicYearId", "code name").sort({ academicYearId: 1, sequence: 1 }).lean(),
      BatchModel.find({}).select(`${baseSelect} programmeId admissionYear expectedGraduationYear`).populate("programmeId", "code name").sort({ admissionYear: -1 }).lean(),
      SectionModel.find({}).select(`${baseSelect} batchId programmeId capacity advisorFacultyId`).populate("batchId", "code name").populate("programmeId", "code name").populate("advisorFacultyId", "name email").sort({ code: 1 }).lean(),
      AcademicTermModel.findOne({ isCurrent: true }).select(`${baseSelect} academicYearId sequence startDate endDate isCurrent`).populate("academicYearId", "code name").lean()
    ]);
    const counts = await countStudentsPerSection(sections.map((row) => toId(row._id)));
    return {
      departments: departments.map((row) => serialiseDepartment(row)),
      programmes: programmes.map((row) => serialiseProgramme(row)),
      academicYears: academicYears.map((row) => serialiseAcademicYear(row)),
      academicTerms: academicTerms.map((row) => serialiseAcademicTerm(row)),
      batches: batches.map((row) => serialiseBatch(row)),
      sections: sections.map(
        (row) => serialiseSection(row, counts.get(toId(row._id)) ?? 0)
      ),
      currentTerm: currentTerm ? serialiseAcademicTerm(currentTerm) : null,
      generatedAt: (/* @__PURE__ */ new Date()).toISOString()
    };
  }
  async function getStructureTree() {
    const result = await deps.cache.getOrLoad(
      { group: CACHE_GROUPS.academicStructure, domain: structureDomains.tree },
      { ttlSeconds: deps.env.CACHE_ACADEMIC_METADATA_TTL_SECONDS, load: loadStructureTree }
    );
    return result.value;
  }
  return {
    getStructureTree,
    list,
    get,
    create,
    update,
    archive,
    countStudentsPerSection,
    assertSectionBelongsToBatch,
    assertTermBelongsToYear,
    ensureSingleCurrent
  };
}
var ACADEMIC_KINDS, asModel, KIND_CONFIG, oidList;
var init_academic_service = __esm({
  "src/modules/academic/academic.service.ts"() {
    init_domains();
    init_app_error();
    init_mongo();
    init_serialisation();
    init_audit_service();
    init_course_model();
    init_course_offering_model();
    init_student_profile_model();
    init_user_model();
    init_academic_model();
    init_academic_serialiser();
    ACADEMIC_KINDS = [
      "department",
      "programme",
      "academicYear",
      "academicTerm",
      "batch",
      "section"
    ];
    asModel = (value) => value;
    KIND_CONFIG = {
      department: {
        kind: "department",
        label: "Department",
        auditResourceType: "department",
        model: asModel(DepartmentModel),
        populate: [{ path: "headFacultyId", select: "name email" }],
        defaultSort: { name: 1 },
        sortable: ["code", "name", "createdAt", "updatedAt"],
        filterFields: [],
        serialise: (doc, count2) => serialiseDepartment(doc)
      },
      programme: {
        kind: "programme",
        label: "Programme",
        auditResourceType: "programme",
        model: asModel(ProgrammeModel),
        populate: [{ path: "departmentId", select: "code name" }],
        defaultSort: { name: 1 },
        sortable: ["code", "name", "durationYears", "createdAt", "updatedAt"],
        filterFields: ["departmentId"],
        serialise: (doc) => serialiseProgramme(doc)
      },
      academicYear: {
        kind: "academicYear",
        label: "Academic year",
        auditResourceType: "academic_year",
        model: asModel(AcademicYearModel),
        populate: [],
        defaultSort: { startDate: -1 },
        sortable: ["code", "name", "startDate", "endDate", "createdAt", "updatedAt"],
        filterFields: [],
        serialise: (doc) => serialiseAcademicYear(doc)
      },
      academicTerm: {
        kind: "academicTerm",
        label: "Academic term",
        auditResourceType: "academic_term",
        model: asModel(AcademicTermModel),
        populate: [{ path: "academicYearId", select: "code name" }],
        defaultSort: { sequence: 1 },
        sortable: ["code", "name", "sequence", "startDate", "endDate", "createdAt", "updatedAt"],
        filterFields: ["academicYearId"],
        serialise: (doc) => serialiseAcademicTerm(doc)
      },
      batch: {
        kind: "batch",
        label: "Batch",
        auditResourceType: "batch",
        model: asModel(BatchModel),
        populate: [{ path: "programmeId", select: "code name" }],
        defaultSort: { admissionYear: -1 },
        sortable: ["code", "name", "admissionYear", "createdAt", "updatedAt"],
        filterFields: ["programmeId"],
        serialise: (doc) => serialiseBatch(doc)
      },
      section: {
        kind: "section",
        label: "Section",
        auditResourceType: "section",
        model: asModel(SectionModel),
        populate: [
          { path: "batchId", select: "code name" },
          { path: "programmeId", select: "code name" },
          { path: "advisorFacultyId", select: "name email" }
        ],
        defaultSort: { code: 1 },
        sortable: ["code", "name", "capacity", "createdAt", "updatedAt"],
        filterFields: ["batchId", "programmeId"],
        serialise: (doc, count2) => serialiseSection(doc, count2)
      }
    };
    oidList = (ids) => ids.map((id) => new Types.ObjectId(id));
  }
});
function issuesFromZod(error) {
  return error.issues.map((issue) => ({
    path: issue.path.map((segment) => String(segment)).join(".") || "_root",
    code: issue.code,
    message: issue.message
  }));
}
function normaliseQueryValue(value) {
  if (Array.isArray(value) && value.length === 1) return value[0];
  if (value && typeof value === "object" && !Array.isArray(value)) {
    const output = {};
    for (const [key, entry] of Object.entries(value)) {
      output[key] = normaliseQueryValue(entry);
    }
    return output;
  }
  return value;
}
function validate(source, schema, options = {}) {
  return (req, _res, next) => {
    const raw = source === "body" ? req.body : source === "query" ? normaliseQueryValue(req.query) : req.params;
    const effectiveSchema = options.strict && typeof schema === "object" && schema !== null && "strict" in schema ? schema.strict() : schema;
    const result = effectiveSchema.safeParse(raw);
    if (!result.success) {
      next(
        validationError(
          source === "query" ? "Some filters are not valid" : source === "params" ? "The request path is not valid" : "Some values in the request are not valid",
          issuesFromZod(result.error)
        )
      );
      return;
    }
    req.validated = { ...req.validated ?? {}, [source]: result.data };
    next();
  };
}
function bodyOf(req) {
  if (req.validated?.body === void 0) {
    throw new Error("Route is missing validateBody; request body was never validated");
  }
  return req.validated.body;
}
function queryOf(req) {
  if (req.validated?.query === void 0) {
    throw new Error("Route is missing validateQuery; query was never validated");
  }
  return req.validated.query;
}
function paramsOf(req) {
  if (req.validated?.params === void 0) {
    throw new Error("Route is missing validateParams; path parameters were never validated");
  }
  return req.validated.params;
}
var validateBody, validateQuery, validateParams, idParamSchema;
var init_validate = __esm({
  "src/infra/http/validate.ts"() {
    init_app_error();
    validateBody = (schema, options) => validate("body", schema, options);
    validateQuery = (schema, options) => validate("query", schema, options);
    validateParams = (schema, options) => validate("params", schema, options);
    idParamSchema = z.object({
      id: z.string().regex(/^[0-9a-fA-F]{24}$/, "Not a valid identifier")
    });
    z.object({}).strict();
  }
});

// src/modules/module-deps.ts
function principalOf(request) {
  if (!request.auth) {
    throw new Error("Route is missing authenticate middleware; no principal is attached");
  }
  return request.auth;
}
var init_module_deps = __esm({
  "src/modules/module-deps.ts"() {
  }
});
function createAcademicRouter(deps) {
  const router = Router();
  const service = createAcademicService(deps);
  const configs = [
    {
      path: "departments",
      kind: "department",
      createSchema: createDepartmentRequestSchema,
      updateSchema: updateDepartmentRequestSchema,
      listSchema: listDepartmentsQuerySchema,
      serialise: (item) => item
    },
    {
      path: "programmes",
      kind: "programme",
      createSchema: createProgrammeRequestSchema,
      updateSchema: updateProgrammeRequestSchema,
      listSchema: listProgrammesQuerySchema,
      serialise: (item) => item
    },
    {
      path: "academic-years",
      kind: "academicYear",
      createSchema: createAcademicYearRequestSchema,
      updateSchema: updateAcademicYearRequestSchema,
      listSchema: listAcademicYearsQuerySchema,
      serialise: (item) => item
    },
    {
      path: "academic-terms",
      kind: "academicTerm",
      createSchema: createAcademicTermRequestSchema,
      updateSchema: updateAcademicTermRequestSchema,
      listSchema: listAcademicTermsQuerySchema,
      serialise: (item) => item
    },
    {
      path: "batches",
      kind: "batch",
      createSchema: createBatchRequestSchema,
      updateSchema: updateBatchRequestSchema,
      listSchema: listBatchesQuerySchema,
      serialise: (item) => item
    },
    {
      path: "sections",
      kind: "section",
      createSchema: createSectionRequestSchema,
      updateSchema: updateSectionRequestSchema,
      listSchema: listSectionsQuerySchema,
      serialise: (item) => item
    }
  ];
  router.get(
    "/academic/structure",
    deps.authenticate,
    deps.requirePermission(READ_PERMISSION),
    handle(async (_req, res) => {
      const tree = await service.getStructureTree();
      sendSuccess(res, tree);
    })
  );
  for (const config of configs) {
    router.get(
      `/${config.path}`,
      deps.authenticate,
      deps.requirePermission(READ_PERMISSION),
      validateQuery(config.listSchema),
      handle(async (req, res) => {
        const query = queryOf(req);
        const result = await service.list(config.kind, query);
        sendPaginated(
          res,
          result.items.map(config.serialise),
          buildPaginationMeta(query.page, query.pageSize, result.total)
        );
      })
    );
    router.post(
      `/${config.path}`,
      deps.requireCsrf,
      deps.authenticate,
      deps.requirePermission(MANAGEMENT_PERMISSION),
      validateBody(config.createSchema),
      handle(async (req, res) => {
        const created = await service.create(
          config.kind,
          bodyOf(req),
          principalOf(req).userId
        );
        sendCreated(res, config.serialise(created));
      })
    );
    router.get(
      `/${config.path}/:id`,
      deps.authenticate,
      deps.requirePermission(READ_PERMISSION),
      validateParams(idParamSchema),
      handle(async (req, res) => {
        const { id } = paramsOf(req);
        const record = await service.get(config.kind, id);
        sendSuccess(res, config.serialise(record));
      })
    );
    router.patch(
      `/${config.path}/:id`,
      deps.requireCsrf,
      deps.authenticate,
      deps.requirePermission(MANAGEMENT_PERMISSION),
      validateParams(idParamSchema),
      validateBody(config.updateSchema),
      handle(async (req, res) => {
        const { id } = paramsOf(req);
        const updated = await service.update(
          config.kind,
          id,
          bodyOf(req),
          principalOf(req).userId
        );
        sendSuccess(res, config.serialise(updated));
      })
    );
    router.post(
      `/${config.path}/:id/archive`,
      deps.requireCsrf,
      deps.authenticate,
      deps.requirePermission(MANAGEMENT_PERMISSION),
      validateParams(idParamSchema),
      validateBody(archiveRequestSchema),
      handle(async (req, res) => {
        const { id } = paramsOf(req);
        const { reason } = bodyOf(req);
        const archived = await service.archive(config.kind, id, reason, principalOf(req).userId);
        sendSuccess(res, config.serialise(archived));
      })
    );
  }
  return router;
}
var archiveRequestSchema, handle, MANAGEMENT_PERMISSION, READ_PERMISSION;
var init_academic_routes = __esm({
  "src/modules/academic/academic.routes.ts"() {
    init_dist();
    init_respond();
    init_validate();
    init_module_deps();
    init_academic_service();
    archiveRequestSchema = z.object({ reason: reasonSchema });
    handle = (fn) => (req, res, next) => {
      fn(req, res).catch(next);
    };
    MANAGEMENT_PERMISSION = "academic:structure:manage";
    READ_PERMISSION = "academic:structure:read";
  }
});

// src/modules/academic/index.ts
var academic_exports = {};
__export(academic_exports, {
  ACADEMIC_KINDS: () => ACADEMIC_KINDS,
  AcademicTermModel: () => AcademicTermModel,
  AcademicYearModel: () => AcademicYearModel,
  BatchModel: () => BatchModel,
  DepartmentModel: () => DepartmentModel,
  ProgrammeModel: () => ProgrammeModel,
  SectionModel: () => SectionModel,
  createAcademicRouter: () => createAcademicRouter,
  createAcademicService: () => createAcademicService,
  serialiseAcademicTerm: () => serialiseAcademicTerm,
  serialiseAcademicYear: () => serialiseAcademicYear,
  serialiseBatch: () => serialiseBatch,
  serialiseDepartment: () => serialiseDepartment,
  serialiseProgramme: () => serialiseProgramme,
  serialiseSection: () => serialiseSection
});
var init_academic = __esm({
  "src/modules/academic/index.ts"() {
    init_academic_service();
    init_academic_routes();
    init_academic_model();
    init_academic_serialiser();
  }
});

// ../../packages/domain/dist/index.js
var dist_exports2 = {};
__export(dist_exports2, {
  DEFAULT_GRACE_MINUTES: () => DEFAULT_GRACE_MINUTES,
  DEFAULT_REMINDER_POLICY: () => DEFAULT_REMINDER_POLICY,
  EMPTY_TALLY: () => EMPTY_TALLY,
  MONITORING_STATUSES: () => MONITORING_STATUSES,
  MONITORING_STATUS_LABELS: () => MONITORING_STATUS_LABELS,
  STUDENT_CLASS_STATUS_LABELS: () => STUDENT_CLASS_STATUS_LABELS,
  addTallies: () => addTallies,
  aggregateInternalTotal: () => aggregateInternalTotal,
  applyPolicy: () => applyPolicy,
  attendancePercentage: () => attendancePercentage,
  attendanceRecovery: () => attendanceRecovery,
  attendanceStanding: () => attendanceStanding,
  deriveMonitoringStatus: () => deriveMonitoringStatus,
  dueReminderStage: () => dueReminderStage,
  findComponentForType: () => findComponentForType,
  instantOf: () => instantOf,
  isDailySummaryDue: () => isDailySummaryDue,
  isFullyCancelled: () => isFullyCancelled,
  isOutstanding: () => isOutstanding,
  isUpcoming: () => isUpcoming,
  markPercentage: () => markPercentage,
  minutesOfDay: () => minutesOfDay,
  statusToTallyKey: () => statusToTallyKey,
  summariseAttendance: () => summariseAttendance,
  validateMark: () => validateMark
});
function addTallies(...tallies) {
  return tallies.reduce(
    (acc, tally) => ({
      present: acc.present + tally.present,
      absent: acc.absent + tally.absent,
      late: acc.late + tally.late,
      excused: acc.excused + tally.excused,
      cancelled: acc.cancelled + tally.cancelled
    }),
    EMPTY_TALLY
  );
}
function applyPolicy(tally, policy) {
  const present = Math.max(0, tally.present);
  const absent = Math.max(0, tally.absent);
  const late = Math.max(0, tally.late);
  const excused = Math.max(0, tally.excused);
  const attended = present + (policy.lateCountsAsPresent ? late : 0);
  const excusedExcluded = policy.excusedExcludedFromConducted ? excused : 0;
  const conducted = present + absent + late + excused - excusedExcluded;
  return {
    conducted,
    attended,
    missed: conducted - attended,
    excusedExcluded
  };
}
function round(value, precision) {
  const factor = 10 ** precision;
  return Math.round(value * factor) / factor;
}
function attendancePercentage(tally, policy, precision = 2) {
  const { conducted, attended } = applyPolicy(tally, policy);
  if (conducted <= 0) return null;
  return round(attended / conducted * 100, precision);
}
function attendanceRecovery(tally, policy) {
  const { conducted, attended } = applyPolicy(tally, policy);
  const requiredFraction = policy.minimumAttendancePercentage / 100;
  if (conducted <= 0) {
    return {
      classesNeededToRecover: 0,
      isRecoverable: true,
      classesCanStillMiss: null,
      marginPercentagePoints: 0
    };
  }
  const current = attended / conducted;
  const marginPercentagePoints = round((current - requiredFraction) * 100, 2);
  if (requiredFraction <= 0) {
    return {
      classesNeededToRecover: 0,
      isRecoverable: true,
      classesCanStillMiss: null,
      marginPercentagePoints
    };
  }
  if (current >= requiredFraction - 1e-9) {
    const tolerable = Math.floor((attended - requiredFraction * conducted) / requiredFraction);
    return {
      classesNeededToRecover: 0,
      isRecoverable: true,
      classesCanStillMiss: Math.max(0, tolerable),
      marginPercentagePoints
    };
  }
  if (requiredFraction >= 1) {
    return {
      classesNeededToRecover: null,
      isRecoverable: false,
      classesCanStillMiss: 0,
      marginPercentagePoints
    };
  }
  const needed = Math.ceil((requiredFraction * conducted - attended) / (1 - requiredFraction));
  return {
    classesNeededToRecover: needed,
    isRecoverable: true,
    classesCanStillMiss: 0,
    marginPercentagePoints
  };
}
function attendanceStanding(tally, policy) {
  const percentage = attendancePercentage(tally, policy);
  if (percentage === null) return "no_data";
  if (percentage < policy.minimumAttendancePercentage) return "short";
  if (percentage < policy.minimumAttendancePercentage + policy.shortageWarningMarginPercent) {
    return "warning";
  }
  return "sufficient";
}
function summariseAttendance(tally, policy) {
  return {
    tally,
    ...applyPolicy(tally, policy),
    percentage: attendancePercentage(tally, policy),
    requiredPercentage: policy.minimumAttendancePercentage,
    standing: attendanceStanding(tally, policy),
    recovery: attendanceRecovery(tally, policy)
  };
}
function isFullyCancelled(tally) {
  return tally.present === 0 && tally.absent === 0 && tally.late === 0 && tally.excused === 0;
}
function statusToTallyKey(status) {
  return status;
}
function roundTo(value, precision, mode) {
  if (mode === "none") return value;
  const factor = 10 ** precision;
  const scaled = value * factor;
  const rounded = mode === "floor" ? Math.floor(scaled + 1e-9) : Math.round(scaled + 1e-9);
  return rounded / factor;
}
function isScored(result) {
  return result.status === "graded" && result.marks !== null;
}
function isPending(result) {
  return result.status === "not_graded";
}
function isDecidedAbsence(result) {
  return result.status === "absent" || result.status === "not_submitted";
}
function scoreRatio(result) {
  if (result.marks === null || result.maxMarks <= 0) return 0;
  return result.marks / result.maxMarks;
}
function selectCounted(component, candidates) {
  const graded = candidates.filter(isScored);
  const pending = candidates.filter(isPending);
  const decided = candidates.filter(isDecidedAbsence);
  if (component.bestOfCount === null) {
    return { counted: graded, mustCountDecided: decided, mustCountPending: pending };
  }
  const ordered = [...graded].sort((a, b) => scoreRatio(b) - scoreRatio(a));
  const counted = ordered.slice(0, component.bestOfCount);
  let allowance = Math.max(0, candidates.length - component.bestOfCount);
  const droppedDecided = Math.min(allowance, decided.length);
  allowance -= droppedDecided;
  const droppedPending = Math.min(allowance, pending.length);
  return {
    counted,
    mustCountDecided: decided.slice(droppedDecided),
    mustCountPending: pending.slice(droppedPending)
  };
}
function assessComponent(component, allResults, includeUnpublished) {
  const byKey = allResults.filter((result) => result.componentKey === component.key);
  const candidates = (byKey.length > 0 ? byKey : allResults.filter((r) => r.componentKey === null && r.type === component.type)).filter((result) => includeUnpublished || result.isPublished);
  const { counted, mustCountDecided, mustCountPending } = selectCounted(component, candidates);
  const notes = [];
  const numerator = counted.reduce((sum, result) => sum + (result.marks ?? 0), 0);
  const scoredMaximum = counted.reduce((sum, result) => sum + result.maxMarks, 0);
  const penaltyMaximum = component.missingTreatment === "zero" ? mustCountDecided.reduce((sum, result) => sum + result.maxMarks, 0) : 0;
  const denominator = scoredMaximum + penaltyMaximum;
  const achievedPercent = denominator > 0 ? numerator / denominator * 100 : null;
  const achieved = achievedPercent === null ? null : achievedPercent / 100 * component.weightagePercent;
  const allGraded = candidates.filter(isScored);
  const gradedCount = allGraded.length;
  const missingCount = candidates.filter(isDecidedAbsence).length;
  const pendingCount = candidates.filter(isPending).length;
  const enoughAssessments = candidates.length >= component.requiredCount;
  const isComplete = enoughAssessments && mustCountPending.length === 0 && (component.missingTreatment === "zero" || mustCountDecided.length === 0);
  if (!enoughAssessments) {
    notes.push(
      `${candidates.length} of ${component.requiredCount} recorded`
    );
  }
  if (mustCountPending.length > 0) {
    notes.push(
      mustCountPending.length === 1 ? "1 not yet graded \u2014 total is provisional" : `${mustCountPending.length} not yet graded \u2014 total is provisional`
    );
  }
  if (mustCountDecided.length > 0) {
    notes.push(
      component.missingTreatment === "zero" ? `${mustCountDecided.length} counted as zero (absent or not submitted)` : `${mustCountDecided.length} excluded as absent or not submitted`
    );
  }
  if (component.bestOfCount !== null && allGraded.length > component.bestOfCount) {
    notes.push(`Best ${component.bestOfCount} of ${allGraded.length} counted`);
  }
  return {
    componentKey: component.key,
    label: component.label,
    type: component.type,
    weightagePercent: component.weightagePercent,
    assessmentIds: candidates.map((result) => result.assessmentId),
    requiredCount: component.requiredCount,
    countedCount: counted.length,
    gradedCount,
    missingCount,
    pendingCount,
    achieved,
    maximum: component.weightagePercent,
    achievedPercent,
    isComplete,
    notes
  };
}
function aggregateInternalTotal(params) {
  const { scheme, results, includeUnpublished = false } = params;
  const components = scheme.components.map(
    (component) => assessComponent(component, results, includeUnpublished)
  );
  const maximum = components.reduce((sum, component) => sum + component.maximum, 0);
  const rawAchieved = components.reduce((sum, component) => sum + (component.achieved ?? 0), 0);
  const roundedAchieved = roundTo(rawAchieved, scheme.roundingPrecision, scheme.rounding);
  const hasAnyResult = results.length > 0;
  const achieved = hasAnyResult ? roundedAchieved : null;
  const notes = [];
  const incomplete = components.filter((component) => !component.isComplete);
  if (incomplete.length > 0) {
    notes.push(`Provisional: ${incomplete.map((c) => c.label).join(", ")} not fully recorded`);
  }
  const componentsPublished = components.filter((component) => {
    const relevant = results.filter(
      (result) => result.componentKey === component.componentKey || result.componentKey === null && result.type === component.type
    );
    return relevant.length > 0 && relevant.every((result) => result.isPublished);
  }).length;
  const isComplete = components.every((component) => component.isComplete) && (!scheme.requireAllComponentsPublished || componentsPublished === components.length);
  if (scheme.requireAllComponentsPublished && componentsPublished < components.length) {
    notes.push("Only published components contribute to this total");
  }
  const percentage = maximum > 0 && achieved !== null ? achieved / maximum * 100 : null;
  return {
    components,
    internalTotal: {
      achieved,
      maximum,
      percentage: percentage === null ? null : roundTo(percentage, 2, "half_up"),
      isComplete,
      componentsPublished,
      componentsTotal: components.length,
      rounding: scheme.rounding,
      notes
    }
  };
}
function validateMark(marks, maxMarks, status) {
  if (status === "graded") {
    if (marks === null || Number.isNaN(marks)) return "Enter a mark, or record why there is none";
    if (marks < 0) return "A mark cannot be negative";
    if (marks > maxMarks) return `The maximum for this assessment is ${maxMarks}`;
    return null;
  }
  if (marks !== null) return "Only a graded result can carry a mark";
  return null;
}
function markPercentage(marks, maxMarks) {
  if (marks === null || maxMarks <= 0) return null;
  return Math.round(marks / maxMarks * 1e3) / 10;
}
function findComponentForType(scheme, type, componentKey) {
  if (componentKey) {
    return scheme.components.find((component) => component.key === componentKey) ?? null;
  }
  const matches = scheme.components.filter((component) => component.type === type);
  return matches.length === 1 ? matches[0] ?? null : null;
}
function minutesOfDay(time) {
  const [hours, minutes] = time.split(":");
  return Number(hours) * 60 + Number(minutes);
}
function instantOf(date, time, utcOffsetMinutes) {
  const [year, month, day] = date.split("-").map(Number);
  const minutes = minutesOfDay(time);
  return new Date(
    Date.UTC(year ?? 1970, (month ?? 1) - 1, day ?? 1, 0, 0, 0, 0) + (minutes - utcOffsetMinutes) * 6e4
  );
}
function deriveMonitoringStatus(input) {
  if (input.occurrenceState === "cancelled") return "cancelled";
  if (input.occurrenceState === "rescheduled") return "rescheduled";
  if (input.sessionState === "submitted") return "submitted";
  if (input.sessionState === "draft") return "draft";
  const start = instantOf(input.date, input.startTime, input.utcOffsetMinutes);
  const end = instantOf(input.date, input.endTime, input.utcOffsetMinutes);
  const graceEnd = new Date(end.getTime() + input.graceMinutes * 6e4);
  if (input.now < start) return "upcoming";
  if (input.now < end) return "in_progress";
  if (input.now < graceEnd) return "awaiting_submission";
  return "pending";
}
function isOutstanding(status) {
  return status === "draft" || status === "pending" || status === "awaiting_submission";
}
function isUpcoming(status) {
  return status === "upcoming";
}
function dueReminderStage(input, policy) {
  const status = deriveMonitoringStatus(input);
  if (status !== "pending" && status !== "draft") return null;
  const end = instantOf(input.date, input.endTime, input.utcOffsetMinutes);
  const elapsedMinutes = (input.now.getTime() - end.getTime()) / 6e4;
  if (elapsedMinutes >= policy.secondReminderMinutes) return "second";
  if (elapsedMinutes >= policy.firstReminderMinutes) return "first";
  return null;
}
function isDailySummaryDue(input, policy) {
  const localNow = new Date(input.now.getTime() + input.utcOffsetMinutes * 6e4);
  const localDate = localNow.toISOString().slice(0, 10);
  const minutesNow = localNow.getUTCHours() * 60 + localNow.getUTCMinutes();
  const dueTime = minutesOfDay(policy.dailySummaryTime);
  const alreadySentToday = input.lastSummaryDate === localDate;
  const due = !alreadySentToday && minutesNow >= dueTime && input.outstandingCount > 0;
  return { due, localDate };
}
var EMPTY_TALLY, MONITORING_STATUSES, DEFAULT_REMINDER_POLICY, DEFAULT_GRACE_MINUTES, MONITORING_STATUS_LABELS, STUDENT_CLASS_STATUS_LABELS;
var init_dist2 = __esm({
  "../../packages/domain/dist/index.js"() {
    EMPTY_TALLY = {
      present: 0,
      absent: 0,
      late: 0,
      excused: 0,
      cancelled: 0
    };
    MONITORING_STATUSES = [
      "upcoming",
      "in_progress",
      "awaiting_submission",
      "draft",
      "pending",
      "submitted",
      "cancelled",
      "rescheduled"
    ];
    DEFAULT_REMINDER_POLICY = {
      firstReminderMinutes: 15,
      secondReminderMinutes: 120,
      dailySummaryTime: "18:00"
    };
    DEFAULT_GRACE_MINUTES = DEFAULT_REMINDER_POLICY.firstReminderMinutes;
    MONITORING_STATUS_LABELS = {
      upcoming: "Upcoming",
      in_progress: "In progress",
      awaiting_submission: "Awaiting submission",
      draft: "Draft",
      pending: "Pending",
      submitted: "Submitted",
      cancelled: "Cancelled",
      rescheduled: "Rescheduled"
    };
    STUDENT_CLASS_STATUS_LABELS = {
      upcoming: "Not yet held",
      in_progress: "In progress",
      awaiting_submission: "Awaiting faculty submission",
      draft: "Awaiting faculty submission",
      pending: "Awaiting faculty submission",
      submitted: "Recorded",
      cancelled: "Cancelled",
      rescheduled: "Rescheduled"
    };
  }
});

// src/modules/enrolments/enrolment.model.ts
var enrolment_model_exports = {};
__export(enrolment_model_exports, {
  EnrolmentModel: () => EnrolmentModel
});
var enrolmentSchemaDefinition, EnrolmentModel;
var init_enrolment_model = __esm({
  "src/modules/enrolments/enrolment.model.ts"() {
    init_schema_conventions();
    enrolmentSchemaDefinition = new Schema(
      {
        courseOfferingId: { type: "ObjectId", ref: "CourseOffering", required: true },
        studentUserId: { type: "ObjectId", ref: "User", required: true },
        sectionId: { type: "ObjectId", ref: "Section", required: true },
        termId: { type: "ObjectId", ref: "AcademicTerm", required: true },
        programmeId: { type: "ObjectId", ref: "Programme", required: true },
        batchId: { type: "ObjectId", ref: "Batch", required: true },
        status: {
          type: String,
          required: true,
          enum: ["active", "dropped", "completed"],
          default: "active"
        },
        enrolledAt: { type: Date, required: true, default: () => /* @__PURE__ */ new Date() },
        enrolledBy: { type: "ObjectId", ref: "User", default: null },
        droppedAt: { type: Date, default: null },
        droppedBy: { type: "ObjectId", ref: "User", default: null },
        dropReason: { type: String, default: null, maxlength: 500 }
      },
      baseSchemaOptions
    );
    enrolmentSchemaDefinition.index(
      { courseOfferingId: 1, studentUserId: 1 },
      { unique: true, name: "uniq_offering_student" }
    );
    enrolmentSchemaDefinition.index({ studentUserId: 1, status: 1, termId: 1 }, { name: "student_status_term" });
    enrolmentSchemaDefinition.index({ courseOfferingId: 1, status: 1 }, { name: "offering_status" });
    EnrolmentModel = model("Enrolment", enrolmentSchemaDefinition, COLLECTIONS.enrolments);
  }
});

// src/modules/assessments/assessment-definition.model.ts
var assessment_definition_model_exports = {};
__export(assessment_definition_model_exports, {
  AssessmentDefinitionModel: () => AssessmentDefinitionModel,
  newResultsVersion: () => newResultsVersion
});
function newResultsVersion() {
  return randomBytes(12).toString("hex");
}
var assessmentDefinitionSchemaDefinition, AssessmentDefinitionModel;
var init_assessment_definition_model = __esm({
  "src/modules/assessments/assessment-definition.model.ts"() {
    init_schema_conventions();
    assessmentDefinitionSchemaDefinition = new Schema(
      {
        courseOfferingId: { type: "ObjectId", ref: "CourseOffering", required: true },
        sectionId: { type: "ObjectId", ref: "Section", required: true },
        termId: { type: "ObjectId", ref: "AcademicTerm", required: true },
        programmeId: { type: "ObjectId", ref: "Programme", required: true },
        componentKey: { type: String, default: null, trim: true, maxlength: 40 },
        type: { type: String, required: true, enum: ["ct1", "ct2", "assignment"] },
        title: { type: String, required: true, trim: true, maxlength: 140 },
        sequence: { type: Number, required: true, min: 1, max: 50 },
        maxMarks: { type: Number, required: true, min: 0.01, max: 1e3 },
        weightagePercent: { type: Number, default: null, min: 0, max: 100 },
        assessmentDate: { type: Date, default: null },
        state: {
          type: String,
          required: true,
          enum: ["draft", "published", "archived"],
          default: "draft"
        },
        instructions: { type: String, default: null, maxlength: 2e3 },
        publishedAt: { type: Date, default: null },
        publishedByUserId: { type: "ObjectId", ref: "User", default: null },
        archivedAt: { type: Date, default: null },
        archiveReason: { type: String, default: null, maxlength: 500 },
        resultsVersion: {
          type: String,
          required: true,
          default: () => newResultsVersion()
        },
        ...actorFields
      },
      baseSchemaOptions
    );
    assessmentDefinitionSchemaDefinition.index(
      { courseOfferingId: 1, type: 1, sequence: 1 },
      { unique: true, name: "uniq_offering_type_sequence" }
    );
    assessmentDefinitionSchemaDefinition.index(
      { courseOfferingId: 1, state: 1 },
      { name: "offering_state" }
    );
    assessmentDefinitionSchemaDefinition.index({ termId: 1, state: 1 }, { name: "term_state" });
    assessmentDefinitionSchemaDefinition.index({ assessmentDate: -1 }, { name: "assessment_date_desc" });
    AssessmentDefinitionModel = model(
      "AssessmentDefinition",
      assessmentDefinitionSchemaDefinition,
      COLLECTIONS.assessmentDefinitions
    );
  }
});

// src/modules/assessments/assessment-result.model.ts
var assessment_result_model_exports = {};
__export(assessment_result_model_exports, {
  AssessmentResultModel: () => AssessmentResultModel
});
var assessmentResultSchemaDefinition, AssessmentResultModel;
var init_assessment_result_model = __esm({
  "src/modules/assessments/assessment-result.model.ts"() {
    init_schema_conventions();
    assessmentResultSchemaDefinition = new Schema(
      {
        assessmentId: { type: "ObjectId", ref: "AssessmentDefinition", required: true },
        courseOfferingId: { type: "ObjectId", ref: "CourseOffering", required: true },
        studentUserId: { type: "ObjectId", ref: "User", required: true },
        enrolmentId: { type: "ObjectId", ref: "Enrolment", required: true },
        termId: { type: "ObjectId", ref: "AcademicTerm", required: true },
        status: {
          type: String,
          required: true,
          enum: ["graded", "absent", "not_submitted", "not_graded"],
          default: "not_graded"
        },
        marks: { type: Number, default: null, min: 0, max: 1e3 },
        countsTowardsTotal: { type: Boolean, required: true, default: true },
        gradedAt: { type: Date, default: null },
        gradedByUserId: { type: "ObjectId", ref: "User", default: null },
        publishedAt: { type: Date, default: null },
        revisionCount: { type: Number, required: true, default: 0, min: 0 },
        lastCorrectionReason: { type: String, default: null, maxlength: 500 },
        ...versionField,
        ...actorFields
      },
      baseSchemaOptions
    );
    assessmentResultSchemaDefinition.index(
      { assessmentId: 1, studentUserId: 1 },
      { unique: true, name: "uniq_assessment_student" }
    );
    assessmentResultSchemaDefinition.index(
      { studentUserId: 1, courseOfferingId: 1 },
      { name: "student_offering" }
    );
    assessmentResultSchemaDefinition.index(
      { courseOfferingId: 1, status: 1 },
      { name: "offering_status" }
    );
    assessmentResultSchemaDefinition.index(
      { assessmentId: 1, status: 1 },
      { name: "assessment_status" }
    );
    AssessmentResultModel = model(
      "AssessmentResult",
      assessmentResultSchemaDefinition,
      COLLECTIONS.assessmentResults
    );
  }
});
var assessmentRevisionSchemaDefinition, AssessmentRevisionModel;
var init_assessment_revision_model = __esm({
  "src/modules/assessments/assessment-revision.model.ts"() {
    init_schema_conventions();
    assessmentRevisionSchemaDefinition = new Schema(
      {
        resultId: { type: "ObjectId", ref: "AssessmentResult", required: true },
        assessmentId: { type: "ObjectId", ref: "AssessmentDefinition", required: true },
        studentUserId: { type: "ObjectId", ref: "User", required: true },
        courseOfferingId: { type: "ObjectId", ref: "CourseOffering", required: true },
        previousStatus: {
          type: String,
          default: null,
          enum: ["graded", "absent", "not_submitted", "not_graded"]
        },
        previousMarks: { type: Number, default: null, min: 0 },
        newStatus: {
          type: String,
          required: true,
          enum: ["graded", "absent", "not_submitted", "not_graded"]
        },
        newMarks: { type: Number, default: null, min: 0 },
        reason: { type: String, default: null, maxlength: 500 },
        changedByUserId: { type: "ObjectId", ref: "User", default: null },
        wasPublished: { type: Boolean, required: true, default: false },
        at: { type: Date, required: true, default: () => /* @__PURE__ */ new Date() }
      },
      { ...baseSchemaOptions, timestamps: false }
    );
    assessmentRevisionSchemaDefinition.index({ resultId: 1, at: -1 }, { name: "result_at" });
    assessmentRevisionSchemaDefinition.index({ assessmentId: 1, at: -1 }, { name: "assessment_at" });
    assessmentRevisionSchemaDefinition.index({ studentUserId: 1, at: -1 }, { name: "student_at" });
    AssessmentRevisionModel = model(
      "AssessmentRevision",
      assessmentRevisionSchemaDefinition,
      COLLECTIONS.assessmentResultRevisions
    );
  }
});

// src/modules/assessments/assessments.serialiser.ts
function asResultStatus(value) {
  return value !== null && value !== void 0 && RESULT_STATUS_SET.has(value) ? value : null;
}
function asAssessmentState(value) {
  return value === "published" || value === "archived" ? value : "draft";
}
function asAssessmentType(value) {
  return value === "ct2" || value === "assignment" ? value : "ct1";
}
function markForStatus(status, marks) {
  if (status !== "graded") return null;
  return typeof marks === "number" && Number.isFinite(marks) ? marks : null;
}
function normaliseDate(value) {
  return toIso(value);
}
function countsTowardsTotal(document, scheme) {
  if (!scheme) return true;
  const component = findComponentForType(
    scheme,
    asAssessmentType(document.type),
    document.componentKey ?? null
  );
  return component !== null && component.weightagePercent > 0;
}
function toAssessmentDefinitionDto(document, context) {
  return {
    id: toId(document._id),
    offering: {
      id: context.offering.id,
      courseCode: context.offering.courseCode,
      courseTitle: context.offering.courseTitle,
      sectionName: context.offering.sectionName,
      termName: context.offering.termName
    },
    componentKey: document.componentKey ?? null,
    type: asAssessmentType(document.type),
    title: document.title,
    sequence: document.sequence,
    maxMarks: document.maxMarks,
    weightagePercent: document.weightagePercent ?? null,
    assessmentDate: toCalendarDate(document.assessmentDate ?? null),
    state: asAssessmentState(document.state),
    instructions: document.instructions ?? null,
    publishedAt: normaliseDate(document.publishedAt),
    publishedBy: toUserRef(document.publishedByUserId ?? null),
    createdBy: toUserRef(document.createdBy ?? null),
    resultsSummary: context.resultsSummary ?? null,
    countsTowardsInternalTotal: countsTowardsTotal(document, context.scheme),
    createdAt: requireIso(document.createdAt),
    updatedAt: requireIso(document.updatedAt)
  };
}
function toAssessmentResultDto(document, options) {
  const status = asResultStatus(document.status) ?? "not_graded";
  const marks = markForStatus(status, document.marks);
  return {
    id: toId(document._id),
    assessmentId: toId(document.assessmentId),
    student: {
      id: options.student.id,
      enrollmentNumber: options.student.enrollmentNumber,
      fullName: options.student.fullName
    },
    status,
    marks,
    outOf: options.outOf,
    percentage: markPercentage(marks, options.outOf),
    countsTowardsTotal: document.countsTowardsTotal ?? true,
    gradedAt: normaliseDate(document.gradedAt),
    gradedBy: toUserRef(options.gradedBy ?? document.gradedByUserId ?? null),
    publishedAt: normaliseDate(document.publishedAt),
    revisionCount: document.revisionCount ?? 0,
    lastCorrectionReason: document.lastCorrectionReason ?? null,
    version: document.version ?? 0
  };
}
function toMarksGridRow(input) {
  const status = input.result ? asResultStatus(input.result.status) : null;
  return {
    studentUserId: input.studentUserId,
    enrolmentId: input.enrolmentId,
    enrollmentNumber: input.enrollmentNumber,
    fullName: input.fullName,
    rollNumber: input.rollNumber,
    resultId: input.result ? toId(input.result._id) : null,
    status,
    marks: markForStatus(status, input.result?.marks),
    version: input.result ? input.result.version ?? 0 : null,
    isPublished: input.isPublished,
    revisionCount: input.result?.revisionCount ?? 0
  };
}
function toMarksGrid(input) {
  return {
    assessment: input.assessment,
    rows: [...input.rows],
    summary: input.summary,
    scheme: input.scheme,
    generatedAt: input.generatedAt
  };
}
function toStudentAssessmentResult(input) {
  const marks = markForStatus(input.status, input.marks);
  return {
    assessmentId: input.assessmentId,
    componentKey: input.componentKey,
    type: input.type,
    title: input.title,
    sequence: input.sequence,
    maxMarks: input.maxMarks,
    weightagePercent: input.weightagePercent,
    assessmentDate: input.assessmentDate,
    status: input.status,
    marks,
    percentage: markPercentage(marks, input.maxMarks),
    publishedAt: input.publishedAt
  };
}
function toRecentStudentAssessmentResult(input, extras) {
  return {
    ...toStudentAssessmentResult(input),
    offeringId: extras.offeringId,
    courseCode: extras.courseCode,
    courseTitle: extras.courseTitle
  };
}
function toStudentComponentView(outcome, assessments) {
  return {
    componentKey: outcome.componentKey,
    label: outcome.label,
    type: outcome.type,
    weightagePercent: outcome.weightagePercent,
    assessments: [...assessments],
    requiredCount: outcome.requiredCount,
    countedCount: outcome.countedCount,
    achieved: outcome.achieved,
    maximum: outcome.maximum,
    achievedPercent: outcome.achievedPercent,
    isComplete: outcome.isComplete,
    notes: [...outcome.notes]
  };
}
function toInternalTotal(total) {
  return {
    achieved: total.achieved,
    maximum: total.maximum,
    percentage: total.percentage,
    isComplete: total.isComplete,
    componentsPublished: total.componentsPublished,
    componentsTotal: total.componentsTotal,
    rounding: total.rounding,
    notes: [...total.notes]
  };
}
function toStudentOfferingAssessments(input) {
  return {
    offering: {
      id: input.offering.id,
      courseCode: input.offering.courseCode,
      courseTitle: input.offering.courseTitle,
      credits: input.offering.credits,
      sectionName: input.offering.sectionName,
      termName: input.offering.termName,
      instructors: [...input.offering.instructors]
    },
    scheme: input.scheme,
    components: [...input.components],
    internalTotal: input.internalTotal,
    generatedAt: input.generatedAt
  };
}
function toStudentAssessmentsResponse(input) {
  return {
    student: {
      id: input.student.id,
      enrollmentNumber: input.student.enrollmentNumber,
      fullName: input.student.fullName
    },
    term: input.term,
    offerings: [...input.offerings],
    recentResults: [...input.recentResults],
    generatedAt: input.generatedAt,
    cached: input.cached
  };
}
function toAssessmentRevisionDto(document, options) {
  return {
    id: toId(document._id),
    resultId: toId(document.resultId),
    student: { id: options.student.id, fullName: options.student.fullName },
    previousStatus: asResultStatus(document.previousStatus),
    previousMarks: document.previousMarks ?? null,
    newStatus: asResultStatus(document.newStatus) ?? "not_graded",
    newMarks: document.newMarks ?? null,
    reason: document.reason ?? null,
    changedBy: toUserRef(options.changedBy ?? document.changedByUserId ?? null),
    changedAt: requireIso(document.at),
    wasPublished: document.wasPublished ?? false
  };
}
var RESULT_STATUS_SET;
var init_assessments_serialiser = __esm({
  "src/modules/assessments/assessments.serialiser.ts"() {
    init_dist2();
    init_serialisation();
    RESULT_STATUS_SET = /* @__PURE__ */ new Set(["graded", "absent", "not_submitted", "not_graded"]);
  }
});
function round2(value) {
  return Math.round(value * 100) / 100;
}
function isAdmin(principal) {
  return principal.primaryRole === "admin" || principal.roles.includes("admin");
}
function actorOf(principal) {
  return { userId: principal.userId, role: principal.primaryRole, name: null };
}
function isDuplicateKeyError3(error) {
  return typeof error === "object" && error !== null && error.code === 11e3;
}
function escapeRegex2(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
function objectId(value) {
  return value instanceof Types.ObjectId ? value : new Types.ObjectId(toId(value));
}
function optionalObjectId(value) {
  const id = toIdOrNull(value);
  return id === null ? null : new Types.ObjectId(id);
}
function isValidObjectId(value) {
  const id = toIdOrNull(value);
  return id !== null && Types.ObjectId.isValid(id);
}
function refString(value, key) {
  if (!value || typeof value !== "object") return null;
  const candidate = value[key];
  return typeof candidate === "string" && candidate.length > 0 ? candidate : null;
}
function completionPercentage(graded, notGraded) {
  const denominator = graded + notGraded;
  return denominator > 0 ? round2(graded / denominator * 100) : null;
}
function summariseResults(rows) {
  let graded = 0;
  let absent = 0;
  let notSubmitted = 0;
  let notGraded = 0;
  const marks = [];
  for (const row of rows) {
    switch (row.status) {
      case "graded":
        graded += 1;
        if (typeof row.marks === "number" && Number.isFinite(row.marks)) marks.push(row.marks);
        break;
      case "absent":
        absent += 1;
        break;
      case "not_submitted":
        notSubmitted += 1;
        break;
      default:
        notGraded += 1;
    }
  }
  return {
    total: rows.length,
    graded,
    absent,
    notSubmitted,
    notGraded,
    average: marks.length > 0 ? round2(marks.reduce((sum, mark) => sum + mark, 0) / marks.length) : null,
    highest: marks.length > 0 ? Math.max(...marks) : null,
    lowest: marks.length > 0 ? Math.min(...marks) : null,
    completionPercentage: completionPercentage(graded, notGraded)
  };
}
function summaryFromTally(tally) {
  if (!tally) return EMPTY_SUMMARY;
  const graded = tally.graded ?? 0;
  const notGraded = tally.notGraded ?? 0;
  const average = tally.average ?? null;
  return {
    total: tally.total ?? 0,
    graded,
    absent: tally.absent ?? 0,
    notSubmitted: tally.notSubmitted ?? 0,
    notGraded,
    average: average === null ? null : round2(average),
    highest: tally.highest ?? null,
    lowest: tally.lowest ?? null,
    completionPercentage: completionPercentage(graded, notGraded)
  };
}
function statusTallyGroup() {
  return {
    $group: {
      _id: "$assessmentId",
      total: { $sum: 1 },
      graded: { $sum: { $cond: [{ $eq: ["$status", "graded"] }, 1, 0] } },
      absent: { $sum: { $cond: [{ $eq: ["$status", "absent"] }, 1, 0] } },
      notSubmitted: { $sum: { $cond: [{ $eq: ["$status", "not_submitted"] }, 1, 0] } },
      notGraded: { $sum: { $cond: [{ $eq: ["$status", "not_graded"] }, 1, 0] } },
      average: { $avg: { $cond: [{ $eq: ["$status", "graded"] }, "$marks", null] } },
      highest: { $max: { $cond: [{ $eq: ["$status", "graded"] }, "$marks", null] } },
      lowest: { $min: { $cond: [{ $eq: ["$status", "graded"] }, "$marks", null] } }
    }
  };
}
function invalidationCount(plan) {
  return (plan.groups?.length ?? 0) + (plan.domains?.length ?? 0);
}
function createAssessmentsService(deps) {
  const logger2 = deps.logger;
  async function assertInstructorScope2(principal, offeringId) {
    if (isAdmin(principal)) return;
    const assignment = await FacultyAssignmentModel.exists({
      courseOfferingId: objectId(offeringId),
      facultyUserId: objectId(principal.userId),
      isActive: true
    });
    if (!assignment) throw scopeDenied("You are not assigned to teach this course offering");
  }
  function assertPermission2(principal, permission) {
    if (!principal.permissions.includes(permission)) throw permissionDenied(permission);
  }
  async function resolveSchemeFor(offering) {
    const override = offering.assessmentSchemeOverride;
    if (override && typeof override === "object") {
      return {
        scheme: assessmentSchemeSchema.parse(override),
        source: "course_offering",
        schemeId: null,
        schemeName: "Course offering override",
        fromOfferingOverride: true
      };
    }
    const resolved = await deps.settings.resolveAssessmentScheme({
      courseOfferingId: offering.id,
      programmeId: toIdOrNull(offering.programmeId)
    });
    return {
      scheme: resolved.scheme,
      source: resolved.source,
      schemeId: resolved.schemeId,
      schemeName: resolved.schemeName,
      fromOfferingOverride: false
    };
  }
  async function resolveScheme(offeringId) {
    const offering = await CourseOfferingModel.findOne({ _id: offeringId }).lean();
    if (!offering) throw notFound("Course offering", offeringId);
    return resolveSchemeFor({
      id: toId(offering._id),
      programmeId: offering.programmeId,
      assessmentSchemeOverride: offering.assessmentSchemeOverride
    });
  }
  async function loadOfferingContexts(offeringIds) {
    const unique = [...new Set(offeringIds.filter((id) => id.length > 0))];
    if (unique.length === 0) return /* @__PURE__ */ new Map();
    const rows = await CourseOfferingModel.find({
      _id: { $in: unique.map((id) => new Types.ObjectId(id)) }
    }).populate([
      { path: "courseId", select: "code title" },
      { path: "sectionId", select: "name code" },
      { path: "termId", select: "name code" }
    ]).lean();
    const missingCourseIds = rows.filter((row) => refString(row.courseId, "code") === null && isValidObjectId(row.courseId)).map((row) => objectId(row.courseId));
    const courseFallback = /* @__PURE__ */ new Map();
    if (missingCourseIds.length > 0) {
      const courses = await CourseModel.find(
        { _id: { $in: missingCourseIds } },
        { code: 1, title: 1 }
      ).lean();
      for (const course of courses) {
        courseFallback.set(toId(course._id), {
          code: course.code ?? "",
          title: course.title ?? ""
        });
      }
    }
    const result = /* @__PURE__ */ new Map();
    for (const row of rows) {
      const id = toId(row._id);
      const courseId = optionalObjectId(row.courseId);
      const fallback = courseId ? courseFallback.get(courseId.toHexString()) : void 0;
      const termName = refString(row.termId, "name");
      const termRef = termName === null ? null : { id: toId(row.termId), code: refString(row.termId, "code") ?? "", name: termName };
      result.set(id, {
        id,
        objectId: objectId(row._id),
        courseId,
        sectionId: optionalObjectId(row.sectionId),
        termId: optionalObjectId(row.termId),
        programmeId: optionalObjectId(row.programmeId),
        assessmentSchemeOverride: row.assessmentSchemeOverride ?? null,
        courseCode: refString(row.courseId, "code") ?? fallback?.code ?? "",
        courseTitle: refString(row.courseId, "title") ?? fallback?.title ?? "",
        sectionName: refString(row.sectionId, "name") ?? (typeof row.sectionName === "string" ? row.sectionName : ""),
        termName: termName ?? (typeof row.termName === "string" ? row.termName : ""),
        termRef,
        credits: typeof row.credits === "number" ? row.credits : 0
      });
    }
    return result;
  }
  async function loadOfferingContext(offeringId) {
    const map = await loadOfferingContexts([offeringId]);
    const offering = map.get(offeringId);
    if (!offering) throw notFound("Course offering", offeringId);
    return offering;
  }
  async function loadDefinitionOrThrow(assessmentId) {
    const definition = await AssessmentDefinitionModel.findOne({
      _id: assessmentId
    }).lean();
    if (!definition) throw notFound("Assessment", assessmentId);
    return definition;
  }
  async function summaryForAssessment(assessmentId) {
    const rows = await AssessmentResultModel.find(
      { assessmentId },
      { status: 1, marks: 1 }
    ).lean();
    return summariseResults(rows);
  }
  function offeringContextOf(offering) {
    return {
      id: offering.id,
      courseCode: offering.courseCode,
      courseTitle: offering.courseTitle,
      sectionName: offering.sectionName,
      termName: offering.termName,
      credits: offering.credits
    };
  }
  async function invalidate(plan) {
    await deps.cache.invalidate(plan);
  }
  function offeringListDomain(offeringId) {
    return { group: CACHE_GROUPS.assessments, domain: assessmentDomains.listForOffering(offeringId) };
  }
  function gridDomain(assessmentId) {
    return {
      group: CACHE_GROUPS.assessments,
      domain: assessmentDomains.gridForAssessment(assessmentId)
    };
  }
  function studentVisibleDomains(studentUserIds) {
    return studentUserIds.flatMap((studentUserId) => [
      { group: CACHE_GROUPS.assessments, domain: assessmentDomains.studentView(studentUserId) },
      { group: CACHE_GROUPS.dashboards, domain: `student:${studentUserId}` }
    ]);
  }
  async function createAssessment(input, principal) {
    const offering = await loadOfferingContext(input.courseOfferingId);
    await assertInstructorScope2(principal, offering.id);
    const resolved = await resolveSchemeFor(offering);
    const component = findComponentForType(resolved.scheme, input.type, input.componentKey ?? null);
    const requestedMax = input.maxMarks;
    const maxMarks = requestedMax ?? component?.defaultMaxMarks;
    if (typeof maxMarks !== "number" || !(maxMarks > 0)) {
      throw academicRuleViolation(
        "This course's assessment scheme has no component of this type, so an explicit maximum mark is required",
        { type: input.type, componentKey: input.componentKey ?? null }
      );
    }
    const weightagePercent = input.weightagePercent !== void 0 ? input.weightagePercent : component?.weightagePercent ?? null;
    const sectionId = offering.sectionId;
    const termId = offering.termId;
    const programmeId = offering.programmeId;
    if (!sectionId || !termId || !programmeId) {
      throw referentialIntegrity(
        "This course offering is missing its section, term or programme and cannot carry assessments"
      );
    }
    let created;
    try {
      created = await AssessmentDefinitionModel.create({
        courseOfferingId: offering.objectId,
        sectionId,
        termId,
        programmeId,
        componentKey: component?.key ?? input.componentKey ?? null,
        type: input.type,
        title: input.title.trim(),
        sequence: input.sequence,
        maxMarks,
        weightagePercent,
        assessmentDate: input.assessmentDate ? /* @__PURE__ */ new Date(`${input.assessmentDate}T00:00:00.000Z`) : null,
        state: "draft",
        instructions: input.instructions ?? null,
        resultsVersion: newResultsVersion(),
        createdBy: principal.userId,
        updatedBy: principal.userId
      });
    } catch (error) {
      if (isDuplicateKeyError3(error)) {
        throw duplicateRecord(
          `This course already has a ${input.type.toUpperCase()} slot numbered ${input.sequence}`,
          { courseOfferingId: offering.id, type: input.type, sequence: input.sequence }
        );
      }
      throw error;
    }
    await deps.audit.record({
      action: "assessment.created",
      resourceType: DEFINITION_RESOURCE,
      resourceId: toId(created._id),
      resourceLabel: created.title,
      actor: actorOf(principal),
      changes: diffFields(
        {},
        {
          title: created.title,
          type: created.type,
          sequence: created.sequence,
          maxMarks: created.maxMarks,
          weightagePercent: created.weightagePercent ?? null
        }
      )
    });
    await invalidate({
      groups: [CACHE_GROUPS.assessments, CACHE_GROUPS.dashboards],
      domains: [offeringListDomain(offering.id)]
    });
    return toAssessmentDefinitionDto(created, {
      offering: offeringContextOf(offering),
      scheme: resolved.scheme,
      resultsSummary: EMPTY_SUMMARY
    });
  }
  async function getAssessment(id, principal) {
    const definition = await loadDefinitionOrThrow(id);
    const offering = await loadOfferingContext(toId(definition.courseOfferingId));
    await assertInstructorScope2(principal, offering.id);
    const resolved = await resolveSchemeFor(offering);
    return toAssessmentDefinitionDto(definition, {
      offering: offeringContextOf(offering),
      scheme: resolved.scheme,
      resultsSummary: await summaryForAssessment(definition._id)
    });
  }
  async function updateAssessment(id, input, principal) {
    const definition = await loadDefinitionOrThrow(id);
    const offering = await loadOfferingContext(toId(definition.courseOfferingId));
    await assertInstructorScope2(principal, offering.id);
    if (definition.state === "archived") {
      throw invalidStateTransition("An archived assessment cannot be edited");
    }
    if (definition.state === "published" && input.maxMarks !== void 0 && input.maxMarks !== definition.maxMarks) {
      throw invalidStateTransition(
        "The maximum marks of a published assessment cannot be changed: every mark already shown to students was entered against the current maximum. Withdraw the publication first."
      );
    }
    const patch = {};
    if (input.title !== void 0) patch.title = input.title.trim();
    if (input.maxMarks !== void 0) patch.maxMarks = input.maxMarks;
    if (input.weightagePercent !== void 0) patch.weightagePercent = input.weightagePercent;
    if (input.assessmentDate !== void 0) {
      patch.assessmentDate = input.assessmentDate ? /* @__PURE__ */ new Date(`${input.assessmentDate}T00:00:00.000Z`) : null;
    }
    if (input.instructions !== void 0) patch.instructions = input.instructions;
    if (Object.keys(patch).length === 0) {
      const current = await resolveSchemeFor(offering);
      return toAssessmentDefinitionDto(definition, {
        offering: offeringContextOf(offering),
        scheme: current.scheme,
        resultsSummary: await summaryForAssessment(definition._id)
      });
    }
    const changes = diffFields(
      {
        title: definition.title,
        maxMarks: definition.maxMarks,
        weightagePercent: definition.weightagePercent ?? null,
        assessmentDate: toCalendarDate(definition.assessmentDate ?? null),
        instructions: definition.instructions ?? null
      },
      {
        ...patch,
        assessmentDate: patch.assessmentDate instanceof Date ? toCalendarDate(patch.assessmentDate) : patch.assessmentDate
      }
    );
    const set = { ...patch, updatedBy: principal.userId };
    if (patch.maxMarks !== void 0 && patch.maxMarks !== definition.maxMarks) {
      set.resultsVersion = newResultsVersion();
    }
    await AssessmentDefinitionModel.updateOne({ _id: definition._id }, { $set: set });
    await deps.audit.record({
      action: "assessment.updated",
      resourceType: DEFINITION_RESOURCE,
      resourceId: id,
      resourceLabel: definition.title,
      actor: actorOf(principal),
      changes
    });
    await invalidate({
      groups: [CACHE_GROUPS.assessments, CACHE_GROUPS.dashboards],
      domains: [offeringListDomain(offering.id), gridDomain(id)]
    });
    const updated = await loadDefinitionOrThrow(id);
    const resolved = await resolveSchemeFor(offering);
    return toAssessmentDefinitionDto(updated, {
      offering: offeringContextOf(offering),
      scheme: resolved.scheme,
      resultsSummary: await summaryForAssessment(updated._id)
    });
  }
  async function archiveAssessment(id, principal) {
    const definition = await loadDefinitionOrThrow(id);
    const offering = await loadOfferingContext(toId(definition.courseOfferingId));
    await assertInstructorScope2(principal, offering.id);
    if (definition.state === "published") {
      throw invalidStateTransition(
        "A published assessment cannot be archived. Withdraw the publication first so students do not keep seeing a withdrawn record."
      );
    }
    if (definition.state === "archived") {
      throw invalidStateTransition("This assessment is already archived");
    }
    await AssessmentDefinitionModel.updateOne(
      { _id: definition._id },
      {
        $set: {
          state: "archived",
          archivedAt: /* @__PURE__ */ new Date(),
          archiveReason: "Archived by an instructor",
          updatedBy: principal.userId
        }
      }
    );
    await deps.audit.record({
      action: "assessment.archived",
      resourceType: DEFINITION_RESOURCE,
      resourceId: id,
      resourceLabel: definition.title,
      actor: actorOf(principal),
      changes: [{ field: "state", before: definition.state, after: "archived" }]
    });
    await invalidate({
      groups: [CACHE_GROUPS.assessments, CACHE_GROUPS.dashboards],
      domains: [offeringListDomain(offering.id), gridDomain(id)]
    });
  }
  async function listAssessments(query, principal) {
    const filter = {};
    if (query.courseOfferingId) filter.courseOfferingId = new Types.ObjectId(query.courseOfferingId);
    if (query.termId) filter.termId = new Types.ObjectId(query.termId);
    if (query.type) filter.type = query.type;
    if (query.state) filter.state = query.state;
    if (query.search) filter.title = { $regex: escapeRegex2(query.search), $options: "i" };
    if (query.mine) {
      const assignments = await FacultyAssignmentModel.find(
        { facultyUserId: objectId(principal.userId), isActive: true },
        { courseOfferingId: 1 }
      ).lean();
      const mineIds = assignments.map((assignment) => toId(assignment.courseOfferingId)).filter((id) => id.length > 0);
      if (mineIds.length === 0) return { items: [], total: 0 };
      if (query.courseOfferingId) {
        if (!mineIds.includes(query.courseOfferingId)) return { items: [], total: 0 };
      } else {
        filter.courseOfferingId = { $in: mineIds.map((id) => new Types.ObjectId(id)) };
      }
    }
    if (query.incompleteOnly) {
      const match = { status: "not_graded" };
      if (query.courseOfferingId) match.courseOfferingId = new Types.ObjectId(query.courseOfferingId);
      if (query.termId) match.termId = new Types.ObjectId(query.termId);
      const incomplete = await AssessmentResultModel.aggregate([
        { $match: match },
        { $group: { _id: "$assessmentId" } }
      ]);
      const ids = incomplete.map((row) => row._id).filter((id) => id !== null);
      if (ids.length === 0) return { items: [], total: 0 };
      filter._id = { $in: ids };
    }
    const sort = {
      [query.sortBy]: query.sortDir === "asc" ? 1 : -1,
      _id: 1
    };
    const skip = (query.page - 1) * query.pageSize;
    const [total, definitions] = await Promise.all([
      AssessmentDefinitionModel.countDocuments(filter),
      AssessmentDefinitionModel.find(filter).sort(sort).skip(skip).limit(query.pageSize).lean()
    ]);
    if (definitions.length === 0) return { items: [], total };
    const rows = definitions;
    const assessmentIds = rows.map((definition) => definition._id);
    const offeringIds = [...new Set(rows.map((definition) => toId(definition.courseOfferingId)))];
    const [tallies, offerings] = await Promise.all([
      AssessmentResultModel.aggregate([
        { $match: { assessmentId: { $in: assessmentIds } } },
        statusTallyGroup()
      ]),
      loadOfferingContexts(offeringIds)
    ]);
    const tallyByAssessment = new Map(
      tallies.map((tally) => [toId(tally._id), summaryFromTally(tally)])
    );
    const schemeByOffering = /* @__PURE__ */ new Map();
    await Promise.all(
      [...offerings.values()].map(async (offering) => {
        schemeByOffering.set(offering.id, await resolveSchemeFor(offering));
      })
    );
    const items = rows.map((definition) => {
      const offeringId = toId(definition.courseOfferingId);
      const offering = offerings.get(offeringId) ?? fallbackOffering(offeringId);
      return toAssessmentDefinitionDto(definition, {
        offering: offeringContextOf(offering),
        scheme: schemeByOffering.get(offeringId)?.scheme ?? null,
        resultsSummary: tallyByAssessment.get(toId(definition._id)) ?? EMPTY_SUMMARY
      });
    });
    return { items, total };
  }
  function fallbackOffering(id) {
    return {
      id,
      objectId: new Types.ObjectId(id),
      courseId: null,
      sectionId: null,
      termId: null,
      programmeId: null,
      assessmentSchemeOverride: null,
      termRef: null,
      courseCode: "",
      courseTitle: "",
      sectionName: "",
      termName: "",
      credits: 0
    };
  }
  async function getMarksGrid(assessmentId, principal) {
    const definition = await loadDefinitionOrThrow(assessmentId);
    const offering = await loadOfferingContext(toId(definition.courseOfferingId));
    await assertInstructorScope2(principal, offering.id);
    const resolved = await resolveSchemeFor(offering);
    const cached = await deps.cache.getOrLoad(
      { group: CACHE_GROUPS.assessments, domain: assessmentDomains.gridForAssessment(assessmentId) },
      {
        ttlSeconds: GRID_TTL_SECONDS,
        load: () => buildGrid(definition, offering, resolved)
      }
    );
    return cached.value;
  }
  async function buildGrid(definition, offering, resolved) {
    const roster = await EnrolmentModel.aggregate([
      { $match: { courseOfferingId: objectId(definition.courseOfferingId), status: "active" } },
      {
        $lookup: {
          from: COLLECTIONS.studentProfiles,
          localField: "studentUserId",
          foreignField: "userId",
          as: "profile"
        }
      },
      { $unwind: { path: "$profile", preserveNullAndEmptyArrays: true } },
      {
        $project: {
          _id: 0,
          enrolmentId: "$_id",
          studentUserId: 1,
          enrollmentNumber: { $ifNull: ["$profile.enrollmentNumber", ""] },
          fullName: { $ifNull: ["$profile.fullName", ""] },
          rollNumber: "$profile.rollNumber"
        }
      },
      { $sort: { enrollmentNumber: 1, studentUserId: 1 } }
    ]);
    const results = await AssessmentResultModel.find({
      assessmentId: definition._id
    }).lean();
    const resultByStudent = new Map(results.map((result) => [toId(result.studentUserId), result]));
    const isPublished = definition.state === "published";
    const rows = roster.map((entry) => {
      const studentUserId = toId(entry.studentUserId);
      const result = resultByStudent.get(studentUserId) ?? null;
      return toMarksGridRow({
        studentUserId,
        enrolmentId: toId(entry.enrolmentId),
        enrollmentNumber: entry.enrollmentNumber ?? "",
        fullName: entry.fullName ?? "",
        rollNumber: entry.rollNumber ?? null,
        result,
        isPublished: isPublished && (result?.publishedAt ?? null) !== null
      });
    });
    return toMarksGrid({
      assessment: toAssessmentDefinitionDto(definition, {
        offering: offeringContextOf(offering),
        scheme: resolved.scheme,
        resultsSummary: summariseResults(results)
      }),
      rows,
      summary: summariseResults(results),
      scheme: resolved.scheme,
      generatedAt: (/* @__PURE__ */ new Date()).toISOString()
    });
  }
  function bulkWriteFailures(error) {
    const candidate = error;
    if (Array.isArray(candidate?.writeErrors)) return candidate.writeErrors;
    const fromResult = candidate?.result?.getWriteErrors?.();
    if (Array.isArray(fromResult)) return fromResult;
    return [];
  }
  async function saveResults(assessmentId, input, principal) {
    const definition = await loadDefinitionOrThrow(assessmentId);
    if (definition.state === "archived") {
      throw invalidStateTransition("Marks cannot be entered for an archived assessment");
    }
    const offeringId = toId(definition.courseOfferingId);
    await assertInstructorScope2(principal, offeringId);
    const isPublished = definition.state === "published";
    if (isPublished) assertPermission2(principal, "assessment:result:correct");
    if (input.expectedDefinitionVersion !== void 0 && input.expectedDefinitionVersion !== definition.resultsVersion) {
      throw conflict(
        "This assessment changed since the grid was loaded. Reload it and re-enter the marks.",
        { currentVersion: definition.resultsVersion }
      );
    }
    const maxMarks = definition.maxMarks;
    const termId = objectId(definition.termId);
    const now = /* @__PURE__ */ new Date();
    const reason = isPublished ? input.mode === "submit" ? "Marks submitted while the assessment was published" : "Marks updated while the assessment was published" : null;
    const rejected = [];
    const accepted = [];
    const seen = /* @__PURE__ */ new Set();
    const studentIds = [...new Set(input.records.map((record) => record.studentUserId))];
    const enrolments = studentIds.length === 0 ? [] : await EnrolmentModel.find({
      courseOfferingId: definition.courseOfferingId,
      studentUserId: { $in: studentIds.map((id) => new Types.ObjectId(id)) },
      status: "active"
    }).lean();
    const enrolmentByStudent = new Map(
      enrolments.map((enrolment) => [toId(enrolment.studentUserId), enrolment])
    );
    for (const record of input.records) {
      if (seen.has(record.studentUserId)) {
        rejected.push({
          studentUserId: record.studentUserId,
          code: "DUPLICATE_ROW",
          message: "This student appears more than once in the submission"
        });
        continue;
      }
      seen.add(record.studentUserId);
      const enrolment = enrolmentByStudent.get(record.studentUserId);
      if (!enrolment) {
        rejected.push({
          studentUserId: record.studentUserId,
          code: "NOT_ENROLLED",
          message: "This student is not actively enrolled on the course offering"
        });
        continue;
      }
      const problem = validateMark(record.marks, maxMarks, record.status);
      if (problem !== null) {
        rejected.push({
          studentUserId: record.studentUserId,
          code: "INVALID_MARK",
          message: problem
        });
        continue;
      }
      accepted.push({ record, enrolment });
    }
    const acceptedIds = accepted.map((row) => row.record.studentUserId);
    const existingRows = acceptedIds.length === 0 ? [] : await AssessmentResultModel.find({
      assessmentId: definition._id,
      studentUserId: { $in: acceptedIds.map((id) => new Types.ObjectId(id)) }
    }).lean();
    const existingByStudent = new Map(
      existingRows.map((result) => [toId(result.studentUserId), result])
    );
    const writable = [];
    for (const row of accepted) {
      const expected = row.record.expectedVersion;
      if (expected === void 0) {
        writable.push(row);
        continue;
      }
      const existing = existingByStudent.get(row.record.studentUserId) ?? null;
      const actual = existing ? existing.version ?? 0 : 0;
      if (actual !== expected) {
        rejected.push({
          studentUserId: row.record.studentUserId,
          code: "CONFLICT",
          message: "This mark was changed by someone else. Reload the grid and try again."
        });
        continue;
      }
      writable.push(row);
    }
    const operations = [];
    const metas = [];
    let unchanged = 0;
    for (const row of writable) {
      const status = row.record.status;
      const marks = status === "graded" ? row.record.marks ?? null : null;
      const existing = existingByStudent.get(row.record.studentUserId) ?? null;
      const alreadyTheSame = existing !== null && existing.status === status && (existing.marks ?? null) === marks && (existing.countsTowardsTotal ?? true) === true && (!isPublished || (existing.publishedAt ?? null) !== null);
      if (alreadyTheSame) {
        unchanged += 1;
        continue;
      }
      const set = {
        status,
        marks,
        countsTowardsTotal: true,
        gradedAt: status === "graded" ? now : null,
        gradedByUserId: status === "graded" ? principal.userId : null,
        updatedBy: principal.userId
      };
      if (isPublished) set.publishedAt = now;
      const filter = {
        assessmentId: definition._id,
        studentUserId: row.record.studentUserId
      };
      const expected = row.record.expectedVersion;
      if (expected !== void 0) filter.version = expected;
      const upsert = expected === void 0 || expected === 0;
      operations.push({
        updateOne: {
          filter,
          update: {
            $set: set,
            $setOnInsert: {
              courseOfferingId: definition.courseOfferingId,
              enrolmentId: row.enrolment._id,
              termId,
              revisionCount: 0
            },
            $inc: { version: 1 }
          },
          upsert
        }
      });
      metas.push({
        studentUserId: row.record.studentUserId,
        existing,
        desiredStatus: status,
        desiredMarks: marks,
        expectedVersion: expected,
        operationIndex: operations.length - 1
      });
    }
    const affectedStudentIds = metas.map((meta) => meta.studentUserId);
    const saved = await withTransaction(
      deps.mongo,
      async (rawSession) => {
        const session = rawSession ?? void 0;
        let savedCount = operations.length;
        let upsertedIds = {};
        if (operations.length > 0) {
          try {
            const result = await AssessmentResultModel.bulkWrite(
              operations,
              { ordered: false, session }
            );
            upsertedIds = result.upsertedIds ?? {};
          } catch (error) {
            const failures = bulkWriteFailures(error);
            const failed = new Set(
              failures.map((failure) => failure.index).filter((index) => index >= 0)
            );
            if (failed.size === 0 || failed.size !== failures.length) throw error;
            for (const index of failed) {
              const meta = metas[index];
              if (!meta) continue;
              rejected.push({
                studentUserId: meta.studentUserId,
                code: "CONFLICT",
                message: "This mark was changed by someone else. Reload the grid and try again."
              });
            }
            savedCount = operations.length - failed.size;
          }
        }
        const strictMetas = metas.filter(
          (meta) => meta.expectedVersion !== void 0 && meta.expectedVersion > 0
        );
        const strictMisses = /* @__PURE__ */ new Set();
        if (strictMetas.length > 0) {
          const refreshed = await AssessmentResultModel.find(
            {
              assessmentId: definition._id,
              studentUserId: {
                $in: strictMetas.map((meta) => new Types.ObjectId(meta.studentUserId))
              }
            },
            { studentUserId: 1, version: 1 }
          ).lean();
          const versionNow = new Map(
            refreshed.map((row) => [toId(row.studentUserId), row.version ?? 0])
          );
          for (const meta of strictMetas) {
            if (versionNow.get(meta.studentUserId) === meta.expectedVersion) {
              strictMisses.add(meta.studentUserId);
              savedCount -= 1;
              rejected.push({
                studentUserId: meta.studentUserId,
                code: "CONFLICT",
                message: "This mark was changed by someone else. Reload the grid and try again."
              });
            }
          }
        }
        if (isPublished) {
          const revisionDocs = [];
          const revisedResultIds = [];
          for (const meta of metas) {
            if (strictMisses.has(meta.studentUserId)) continue;
            const resultId = meta.existing?._id ?? upsertedIds[meta.operationIndex] ?? null;
            if (resultId === null) continue;
            revisionDocs.push({
              resultId,
              assessmentId: definition._id,
              studentUserId: meta.studentUserId,
              courseOfferingId: definition.courseOfferingId,
              previousStatus: meta.existing ? meta.existing.status : null,
              previousMarks: meta.existing?.marks ?? null,
              newStatus: meta.desiredStatus,
              newMarks: meta.desiredMarks,
              reason,
              changedByUserId: principal.userId,
              wasPublished: true,
              at: now
            });
            revisedResultIds.push(resultId);
          }
          if (revisionDocs.length > 0) {
            await AssessmentRevisionModel.insertMany(
              revisionDocs,
              { session }
            );
            await AssessmentResultModel.updateMany(
              { _id: { $in: revisedResultIds } },
              { $inc: { revisionCount: 1 }, $set: { lastCorrectionReason: reason } },
              { session }
            );
          }
        }
        await AssessmentDefinitionModel.updateOne(
          { _id: definition._id },
          { $set: { resultsVersion: newResultsVersion(), updatedBy: principal.userId } },
          { session }
        );
        await deps.audit.record({
          action: "assessment.results_saved",
          resourceType: DEFINITION_RESOURCE,
          resourceId: assessmentId,
          resourceLabel: definition.title,
          actor: actorOf(principal),
          reason: reason ?? (input.mode === "submit" ? "Marks submitted" : "Marks saved as draft"),
          changes: [
            { field: "saved", before: null, after: savedCount },
            { field: "unchanged", before: null, after: unchanged },
            { field: "rejected", before: null, after: rejected.length },
            { field: "students", before: null, after: affectedStudentIds.slice(0, 50) }
          ],
          session
        });
        return savedCount;
      },
      { logger: logger2, label: "assessments.saveResults" }
    );
    const invalidated = {
      groups: [CACHE_GROUPS.dashboards, CACHE_GROUPS.reports],
      domains: [
        gridDomain(assessmentId),
        offeringListDomain(offeringId),
        ...studentVisibleDomains(affectedStudentIds)
      ]
    };
    await invalidate(invalidated);
    return {
      saved,
      unchanged,
      rejected,
      summary: await summaryForAssessment(definition._id),
      invalidatedCaches: invalidationCount(invalidated)
    };
  }
  async function publish(assessmentId, input, principal) {
    const definition = await loadDefinitionOrThrow(assessmentId);
    const offering = await loadOfferingContext(toId(definition.courseOfferingId));
    await assertInstructorScope2(principal, offering.id);
    assertPermission2(principal, "assessment:result:publish");
    if (definition.state === "published") {
      throw invalidStateTransition("This assessment is already published");
    }
    if (definition.state === "archived") {
      throw invalidStateTransition("An archived assessment cannot be published");
    }
    const [tally] = await AssessmentResultModel.aggregate([
      { $match: { assessmentId: definition._id } },
      {
        $group: {
          _id: null,
          total: { $sum: 1 },
          notGraded: { $sum: { $cond: [{ $eq: ["$status", "not_graded"] }, 1, 0] } }
        }
      }
    ]);
    const recorded = tally?.total ?? 0;
    const ungraded = tally?.notGraded ?? 0;
    const rosterCount = await EnrolmentModel.countDocuments({
      courseOfferingId: definition.courseOfferingId,
      status: "active"
    });
    const unrecorded = Math.max(0, rosterCount - recorded);
    const incompleteRows = ungraded + unrecorded;
    if (incompleteRows > 0 && !input.acknowledgeIncomplete) {
      throw academicRuleViolation(
        `${incompleteRows} ${incompleteRows === 1 ? "student has" : "students have"} no decision recorded yet. Publishing now will only show a provisional total.`,
        { incompleteRows }
      );
    }
    const studentsWithResults = (await AssessmentResultModel.find(
      { assessmentId: definition._id },
      { studentUserId: 1 }
    ).lean()).map((row) => toId(row.studentUserId));
    const now = /* @__PURE__ */ new Date();
    const publishedResults = await withTransaction(
      deps.mongo,
      async (rawSession) => {
        const session = rawSession ?? void 0;
        await AssessmentDefinitionModel.updateOne(
          { _id: definition._id, state: { $ne: "published" } },
          {
            $set: {
              state: "published",
              publishedAt: now,
              publishedByUserId: principal.userId,
              updatedBy: principal.userId
            }
          },
          { session }
        );
        await AssessmentResultModel.updateMany(
          { assessmentId: definition._id },
          { $set: { publishedAt: now, updatedBy: principal.userId } },
          { session }
        );
        await deps.audit.record({
          action: "assessment.published",
          resourceType: DEFINITION_RESOURCE,
          resourceId: assessmentId,
          resourceLabel: definition.title,
          actor: actorOf(principal),
          reason: input.note ?? null,
          changes: [
            { field: "state", before: definition.state, after: "published" },
            { field: "incompleteRows", before: null, after: incompleteRows }
          ],
          session
        });
        return recorded;
      },
      { logger: logger2, label: "assessments.publish" }
    );
    await invalidate({
      groups: [CACHE_GROUPS.assessments, CACHE_GROUPS.dashboards, CACHE_GROUPS.reports],
      domains: [
        gridDomain(assessmentId),
        offeringListDomain(offering.id),
        ...studentVisibleDomains(studentsWithResults)
      ]
    });
    const updated = await loadDefinitionOrThrow(assessmentId);
    const resolved = await resolveSchemeFor(offering);
    return {
      assessment: toAssessmentDefinitionDto(updated, {
        offering: offeringContextOf(offering),
        scheme: resolved.scheme,
        resultsSummary: await summaryForAssessment(updated._id)
      }),
      publishedResults,
      notifiedStudents: 0,
      incompleteRows
    };
  }
  async function unpublish(assessmentId, input, principal) {
    const definition = await loadDefinitionOrThrow(assessmentId);
    const offering = await loadOfferingContext(toId(definition.courseOfferingId));
    await assertInstructorScope2(principal, offering.id);
    assertPermission2(principal, "assessment:result:unpublish");
    if (!isAdmin(principal)) throw permissionDenied("assessment:result:unpublish");
    const reason = input.reason.trim();
    if (reason.length < 3) {
      throw validationError("A reason is required to withdraw a publication", [
        { path: "reason", code: "custom", message: "Give a reason for withdrawing the results" }
      ]);
    }
    if (definition.state !== "published") {
      throw invalidStateTransition("Only a published assessment can have its publication withdrawn");
    }
    const studentIds = (await AssessmentResultModel.find(
      { assessmentId: definition._id },
      { studentUserId: 1 }
    ).lean()).map((row) => toId(row.studentUserId));
    await withTransaction(
      deps.mongo,
      async (rawSession) => {
        const session = rawSession ?? void 0;
        await AssessmentDefinitionModel.updateOne(
          { _id: definition._id, state: "published" },
          {
            $set: {
              state: "draft",
              publishedAt: null,
              publishedByUserId: null,
              updatedBy: principal.userId
            }
          },
          { session }
        );
        await deps.audit.record({
          action: "assessment.unpublished",
          resourceType: DEFINITION_RESOURCE,
          resourceId: assessmentId,
          resourceLabel: definition.title,
          actor: actorOf(principal),
          reason,
          changes: [{ field: "state", before: "published", after: "draft" }],
          session
        });
      },
      { logger: logger2, label: "assessments.unpublish" }
    );
    await invalidate({
      groups: [CACHE_GROUPS.assessments, CACHE_GROUPS.dashboards, CACHE_GROUPS.reports],
      domains: [
        gridDomain(assessmentId),
        offeringListDomain(offering.id),
        ...studentVisibleDomains(studentIds)
      ]
    });
    const updated = await loadDefinitionOrThrow(assessmentId);
    const resolved = await resolveSchemeFor(offering);
    return toAssessmentDefinitionDto(updated, {
      offering: offeringContextOf(offering),
      scheme: resolved.scheme,
      resultsSummary: await summaryForAssessment(updated._id)
    });
  }
  async function correctResult(assessmentId, studentUserId, input, principal) {
    const definition = await loadDefinitionOrThrow(assessmentId);
    await assertInstructorScope2(principal, toId(definition.courseOfferingId));
    assertPermission2(principal, "assessment:result:correct");
    const problem = validateMark(input.marks, definition.maxMarks, input.status);
    if (problem !== null) {
      throw validationError(problem, [{ path: "marks", code: "custom", message: problem }]);
    }
    const reason = input.reason.trim();
    if (reason.length === 0) {
      throw validationError("A reason is required to correct a mark", [
        { path: "reason", code: "custom", message: "Explain why the mark is being corrected" }
      ]);
    }
    const existing = await AssessmentResultModel.findOne({
      assessmentId: definition._id,
      studentUserId
    }).lean();
    if (!existing) throw notFound("Assessment result for this student", studentUserId);
    if (input.expectedVersion !== void 0 && (existing.version ?? 0) !== input.expectedVersion) {
      throw conflict("This mark was changed by someone else. Reload it and try again.", {
        currentVersion: existing.version ?? 0
      });
    }
    const marks = input.status === "graded" ? input.marks ?? null : null;
    const wasPublished = definition.state === "published" || (existing.publishedAt ?? null) !== null;
    const now = /* @__PURE__ */ new Date();
    const previousStatus = existing.status;
    const previousMarks = existing.marks ?? null;
    const updated = await withTransaction(
      deps.mongo,
      async (rawSession) => {
        const session = rawSession ?? void 0;
        const filter = { _id: existing._id };
        if (input.expectedVersion !== void 0) filter.version = input.expectedVersion;
        const document = await AssessmentResultModel.findOneAndUpdate(
          filter,
          {
            $set: {
              status: input.status,
              marks,
              gradedAt: input.status === "graded" ? now : existing.gradedAt ?? null,
              gradedByUserId: input.status === "graded" ? principal.userId : null,
              lastCorrectionReason: reason,
              updatedBy: principal.userId
            },
            $inc: { version: 1, revisionCount: 1 }
          },
          { new: true, session }
        ).lean();
        if (!document) {
          throw conflict("This mark was changed by someone else. Reload it and try again.");
        }
        const revision = {
          resultId: new Types.ObjectId(toId(existing._id)),
          assessmentId: new Types.ObjectId(toId(definition._id)),
          studentUserId: new Types.ObjectId(studentUserId),
          courseOfferingId: new Types.ObjectId(toId(definition.courseOfferingId)),
          previousStatus,
          previousMarks,
          newStatus: input.status,
          newMarks: marks,
          reason,
          changedByUserId: new Types.ObjectId(principal.userId),
          wasPublished,
          at: now
        };
        await AssessmentRevisionModel.create([revision]);
        await deps.audit.record({
          action: "assessment.result_corrected",
          resourceType: RESULT_RESOURCE,
          resourceId: toId(existing._id),
          resourceLabel: definition.title,
          actor: actorOf(principal),
          reason,
          changes: [
            { field: "status", before: previousStatus, after: input.status },
            { field: "marks", before: previousMarks, after: marks }
          ],
          session
        });
        return document;
      },
      { logger: logger2, label: "assessments.correctResult" }
    );
    await invalidate({
      groups: [CACHE_GROUPS.dashboards, CACHE_GROUPS.reports],
      domains: [
        gridDomain(assessmentId),
        offeringListDomain(toId(definition.courseOfferingId)),
        ...studentVisibleDomains([studentUserId])
      ]
    });
    const profile = await StudentProfileModel.findOne({ userId: studentUserId }).lean();
    return toAssessmentResultDto(updated, {
      student: {
        id: studentUserId,
        enrollmentNumber: profile?.enrollmentNumber ?? "",
        fullName: profile?.fullName ?? ""
      },
      outOf: definition.maxMarks,
      gradedBy: principal.userId
    });
  }
  async function listRevisions(assessmentId, query, principal) {
    const definition = await loadDefinitionOrThrow(assessmentId);
    if (principal) await assertInstructorScope2(principal, toId(definition.courseOfferingId));
    const skip = (query.page - 1) * query.pageSize;
    const [total, revisions] = await Promise.all([
      AssessmentRevisionModel.countDocuments({ assessmentId: definition._id }),
      AssessmentRevisionModel.find({ assessmentId: definition._id }).sort({ at: -1, _id: -1 }).skip(skip).limit(query.pageSize).lean()
    ]);
    const revisionRows = revisions;
    const studentIds = [...new Set(revisionRows.map((revision) => toId(revision.studentUserId)))];
    const profiles = studentIds.length === 0 ? [] : await StudentProfileModel.find(
      { userId: { $in: studentIds.map((id) => new Types.ObjectId(id)) } },
      { userId: 1, fullName: 1 }
    ).lean();
    const profileByUser = new Map(profiles.map((profile) => [toId(profile.userId), profile]));
    const items = revisionRows.map((revision) => {
      const studentUserId = toId(revision.studentUserId);
      const profile = profileByUser.get(studentUserId);
      return toAssessmentRevisionDto(revision, {
        student: { id: studentUserId, fullName: profile?.fullName ?? "" }
      });
    });
    return { items, total };
  }
  function referencedAssessmentIds(payload) {
    const ids = /* @__PURE__ */ new Set();
    for (const offering of payload.offerings) {
      for (const component of offering.components) {
        for (const assessment of component.assessments) ids.add(assessment.assessmentId);
      }
    }
    for (const result of payload.recentResults) ids.add(result.assessmentId);
    return [...ids];
  }
  function studentViewTtlSeconds() {
    return deps.env?.CACHE_DASHBOARD_STUDENT_TTL_SECONDS ?? STUDENT_VIEW_FALLBACK_TTL_SECONDS;
  }
  async function studentView(query) {
    const cacheResult = await deps.cache.getOrLoad(
      {
        group: CACHE_GROUPS.assessments,
        domain: assessmentDomains.studentView(query.studentUserId)
      },
      {
        ttlSeconds: studentViewTtlSeconds(),
        load: () => buildStudentView(query),
        revalidate: async (cached) => {
          const ids = referencedAssessmentIds(cached);
          if (ids.length === 0) return true;
          const stillPublished = await AssessmentDefinitionModel.find(
            { _id: { $in: ids.map((id) => new Types.ObjectId(id)) }, state: "published" },
            { _id: 1 }
          ).lean();
          return stillPublished.length === ids.length;
        }
      }
    );
    return { ...cacheResult.value, cached: cacheResult.source === "cache" };
  }
  async function buildStudentView(query) {
    const generatedAt = (/* @__PURE__ */ new Date()).toISOString();
    const profile = await StudentProfileModel.findOne({
      userId: query.studentUserId
    }).lean();
    if (!profile) throw notFound("Student profile", query.studentUserId);
    const student = {
      id: query.studentUserId,
      enrollmentNumber: profile.enrollmentNumber ?? "",
      fullName: profile.fullName ?? ""
    };
    const enrolmentFilter = {
      studentUserId: new Types.ObjectId(query.studentUserId),
      status: "active"
    };
    if (query.termId) enrolmentFilter.termId = new Types.ObjectId(query.termId);
    if (query.courseOfferingId) {
      enrolmentFilter.courseOfferingId = new Types.ObjectId(query.courseOfferingId);
    }
    const enrolments = await EnrolmentModel.find(enrolmentFilter).lean();
    if (enrolments.length === 0) {
      return toStudentAssessmentsResponse({
        student,
        term: null,
        offerings: [],
        recentResults: [],
        generatedAt,
        cached: false
      });
    }
    const offeringIds = [...new Set(enrolments.map((enrolment) => toId(enrolment.courseOfferingId)))];
    const offerings = await loadOfferingContexts(offeringIds);
    const definitionFilter = {
      courseOfferingId: { $in: offeringIds.map((id) => new Types.ObjectId(id)) },
      state: "published"
    };
    if (query.termId) definitionFilter.termId = new Types.ObjectId(query.termId);
    const rawDefinitions = await AssessmentDefinitionModel.find(definitionFilter).sort({ type: 1, sequence: 1 }).lean();
    const definitions = rawDefinitions.filter((definition) => definition.state === "published");
    const definitionIds = definitions.map((definition) => definition._id);
    const results = definitionIds.length === 0 ? [] : await AssessmentResultModel.find({
      assessmentId: { $in: definitionIds },
      studentUserId: new Types.ObjectId(query.studentUserId)
    }).lean();
    const resultByAssessment = new Map(
      results.map((result) => [toId(result.assessmentId), result])
    );
    const instructorsByOffering = await loadInstructors(offeringIds);
    const offeringViews = [];
    const recent = [];
    for (const offeringId of offeringIds) {
      const offering = offerings.get(offeringId) ?? fallbackOffering(offeringId);
      const resolved = await resolveSchemeFor(offering);
      const offeringDefinitions = definitions.filter(
        (definition) => toId(definition.courseOfferingId) === offeringId
      );
      const inputs = offeringDefinitions.map((definition) => {
        const result = resultByAssessment.get(toId(definition._id));
        if (!result) {
          return {
            assessmentId: toId(definition._id),
            componentKey: definition.componentKey ?? null,
            type: definition.type,
            title: definition.title,
            sequence: definition.sequence,
            maxMarks: definition.maxMarks,
            status: "not_graded",
            marks: null,
            isPublished: true,
            assessmentDate: toCalendarDate(definition.assessmentDate ?? null)
          };
        }
        return resultInput(definition, result, true);
      });
      const outcome = aggregateInternalTotal({
        scheme: resolved.scheme,
        results: inputs,
        includeUnpublished: false
      });
      const components = outcome.components.map((component) => {
        const componentDefinitions = offeringDefinitions.filter(
          (definition) => definition.componentKey === component.componentKey || definition.componentKey === null && definition.type === component.type
        );
        const assessments = componentDefinitions.map((definition) => {
          const result = resultByAssessment.get(toId(definition._id));
          const publishedAt = toIso(result?.publishedAt ?? null) ?? toIso(definition.publishedAt) ?? generatedAt;
          if (!result) {
            return toStudentAssessmentResult({
              assessmentId: toId(definition._id),
              componentKey: definition.componentKey ?? null,
              type: definition.type,
              title: definition.title,
              sequence: definition.sequence,
              maxMarks: definition.maxMarks,
              weightagePercent: definition.weightagePercent ?? null,
              assessmentDate: toCalendarDate(definition.assessmentDate ?? null),
              status: "not_graded",
              marks: null,
              publishedAt
            });
          }
          return toStudentAssessmentResult(studentResultInput(definition, result, publishedAt));
        });
        return toStudentComponentView(component, assessments);
      });
      for (const definition of offeringDefinitions) {
        const result = resultByAssessment.get(toId(definition._id));
        if (!result) continue;
        recent.push({
          result,
          definition,
          offering,
          publishedAt: toIso(result.publishedAt) ?? toIso(definition.publishedAt) ?? generatedAt
        });
      }
      offeringViews.push(
        toStudentOfferingAssessments({
          offering: {
            id: offering.id,
            courseCode: offering.courseCode,
            courseTitle: offering.courseTitle,
            credits: offering.credits,
            sectionName: offering.sectionName,
            termName: offering.termName,
            instructors: instructorsByOffering.get(offeringId) ?? []
          },
          scheme: resolved.scheme,
          components,
          internalTotal: toInternalTotal(outcome.internalTotal),
          generatedAt
        })
      );
    }
    recent.sort((a, b) => a.publishedAt < b.publishedAt ? 1 : a.publishedAt > b.publishedAt ? -1 : 0);
    const recentResults = recent.slice(0, 5).map(
      (entry) => toRecentStudentAssessmentResult(
        studentResultInput(
          entry.definition,
          entry.result,
          toIso(entry.result.publishedAt) ?? toIso(entry.definition.publishedAt) ?? generatedAt
        ),
        {
          offeringId: entry.offering.id,
          courseCode: entry.offering.courseCode,
          courseTitle: entry.offering.courseTitle
        }
      )
    );
    return toStudentAssessmentsResponse({
      student,
      term: resolveTermRef(offerings, query.termId),
      offerings: offeringViews,
      recentResults,
      generatedAt,
      cached: false
    });
  }
  function resolveTermRef(offerings, requestedTermId) {
    for (const offering of offerings.values()) {
      if (requestedTermId !== void 0 && offering.termId?.toHexString() !== requestedTermId) {
        continue;
      }
      if (offering.termRef) return offering.termRef;
    }
    return null;
  }
  function resultInput(definition, result, isPublished) {
    return {
      assessmentId: toId(definition._id),
      componentKey: definition.componentKey ?? null,
      type: definition.type,
      title: definition.title,
      sequence: definition.sequence,
      maxMarks: definition.maxMarks,
      status: resultStatus(result.status),
      marks: result.marks ?? null,
      isPublished,
      assessmentDate: toCalendarDate(definition.assessmentDate ?? null)
    };
  }
  function studentResultInput(definition, result, publishedAt) {
    return {
      assessmentId: toId(definition._id),
      componentKey: definition.componentKey ?? null,
      type: definition.type,
      title: definition.title,
      sequence: definition.sequence,
      maxMarks: definition.maxMarks,
      weightagePercent: definition.weightagePercent ?? null,
      assessmentDate: toCalendarDate(definition.assessmentDate ?? null),
      status: resultStatus(result.status),
      marks: result.marks ?? null,
      publishedAt
    };
  }
  function resultStatus(value) {
    return value === "graded" || value === "absent" || value === "not_submitted" ? value : "not_graded";
  }
  async function loadInstructors(offeringIds) {
    const result = /* @__PURE__ */ new Map();
    if (offeringIds.length === 0) return result;
    const assignments = await FacultyAssignmentModel.find({
      courseOfferingId: { $in: offeringIds.map((id) => new Types.ObjectId(id)) },
      isActive: true
    }).populate({ path: "facultyUserId", select: "name" }).lean();
    for (const assignment of assignments) {
      const offeringId = toId(assignment.courseOfferingId);
      const name = refString(assignment.facultyUserId, "name") ?? "";
      if (name.length === 0) continue;
      const list = result.get(offeringId) ?? [];
      list.push(name);
      result.set(offeringId, list);
    }
    return result;
  }
  async function studentOfferingView(query) {
    const view = await studentView({
      studentUserId: query.studentUserId,
      courseOfferingId: query.courseOfferingId
    });
    const offering = view.offerings.find((entry) => entry.offering.id === query.courseOfferingId);
    if (!offering) throw notFound("Assessment for this course offering");
    return offering;
  }
  function computeInternalTotals(params) {
    const byStudent = /* @__PURE__ */ new Map();
    const definitionById = new Map(
      params.definitions.map((definition) => [toId(definition._id), definition])
    );
    for (const result of params.results) {
      const definition = definitionById.get(toId(result.assessmentId));
      if (!definition) continue;
      const studentUserId = toId(result.studentUserId);
      const list = byStudent.get(studentUserId) ?? [];
      list.push(resultInput(definition, result, definition.state === "published"));
      byStudent.set(studentUserId, list);
    }
    return params.studentUserIds.map((studentUserId) => {
      const profile = params.profiles.get(studentUserId);
      const outcome = aggregateInternalTotal({
        scheme: params.scheme,
        results: byStudent.get(studentUserId) ?? [],
        includeUnpublished: false
      });
      return {
        studentUserId,
        enrollmentNumber: profile?.enrollmentNumber ?? "",
        fullName: profile?.fullName ?? "",
        achieved: outcome.internalTotal.achieved,
        maximum: outcome.internalTotal.maximum,
        percentage: outcome.internalTotal.percentage,
        isComplete: outcome.internalTotal.isComplete
      };
    }).sort(
      (a, b) => a.enrollmentNumber < b.enrollmentNumber ? -1 : a.enrollmentNumber > b.enrollmentNumber ? 1 : 0
    );
  }
  async function internalTotalsFor(offeringId, studentUserIds) {
    const offering = await loadOfferingContext(offeringId);
    const resolved = await resolveSchemeFor(offering);
    const ids = [...new Set(studentUserIds)];
    if (ids.length === 0) return [];
    const objectIds2 = ids.map((id) => new Types.ObjectId(id));
    const [definitions, results, profiles] = await Promise.all([
      AssessmentDefinitionModel.find({
        courseOfferingId: offering.objectId,
        state: { $ne: "archived" }
      }).lean(),
      AssessmentResultModel.find({
        courseOfferingId: offering.objectId,
        studentUserId: { $in: objectIds2 }
      }).lean(),
      StudentProfileModel.find(
        { userId: { $in: objectIds2 } },
        { userId: 1, enrollmentNumber: 1, fullName: 1 }
      ).lean()
    ]);
    const profileByUser = new Map(
      profiles.map((profile) => [toId(profile.userId), profile])
    );
    return computeInternalTotals({
      scheme: resolved.scheme,
      definitions,
      results,
      studentUserIds: ids,
      profiles: profileByUser
    });
  }
  async function offeringReport(offeringId, principal) {
    const offering = await loadOfferingContext(offeringId);
    await assertInstructorScope2(principal, offeringId);
    const resolved = await resolveSchemeFor(offering);
    const definitions = await AssessmentDefinitionModel.find({
      courseOfferingId: offering.objectId,
      state: { $ne: "archived" }
    }).sort({ type: 1, sequence: 1 }).lean();
    const tallies = await AssessmentResultModel.aggregate([
      { $match: { courseOfferingId: offering.objectId } },
      statusTallyGroup()
    ]);
    const summaryByAssessment = new Map(
      tallies.map((tally) => [toId(tally._id), summaryFromTally(tally)])
    );
    const missingAgg = await AssessmentResultModel.aggregate([
      { $match: { courseOfferingId: offering.objectId, status: "not_graded" } },
      { $group: { _id: "$studentUserId", assessmentIds: { $addToSet: "$assessmentId" } } }
    ]);
    const enrolments = await EnrolmentModel.find({
      courseOfferingId: offering.objectId,
      status: "active"
    }).lean();
    const enrolmentStudentIds = [
      ...new Set(enrolments.map((enrolment) => toId(enrolment.studentUserId)))
    ];
    const missingStudentIds = missingAgg.map((row) => toId(row._id));
    const allStudentIds = [.../* @__PURE__ */ new Set([...enrolmentStudentIds, ...missingStudentIds])];
    const [rawResults, rawProfiles] = await Promise.all([
      AssessmentResultModel.find({ courseOfferingId: offering.objectId }).lean(),
      allStudentIds.length === 0 ? Promise.resolve([]) : StudentProfileModel.find(
        { userId: { $in: allStudentIds.map((id) => new Types.ObjectId(id)) } },
        { userId: 1, enrollmentNumber: 1, fullName: 1 }
      ).lean()
    ]);
    const results = rawResults;
    const profileByUser = new Map(
      rawProfiles.map((profile) => [toId(profile.userId), profile])
    );
    const internalTotals = computeInternalTotals({
      scheme: resolved.scheme,
      definitions,
      results,
      studentUserIds: enrolmentStudentIds,
      profiles: profileByUser
    });
    const definitionById = new Map(
      definitions.map((definition) => [toId(definition._id), definition])
    );
    const assessments = definitions.map((definition) => {
      const summary = summaryByAssessment.get(toId(definition._id)) ?? EMPTY_SUMMARY;
      return {
        id: toId(definition._id),
        type: definition.type,
        title: definition.title,
        sequence: definition.sequence,
        maxMarks: definition.maxMarks,
        state: definition.state,
        assessmentDate: toCalendarDate(definition.assessmentDate ?? null),
        graded: summary.graded,
        absent: summary.absent,
        notSubmitted: summary.notSubmitted,
        notGraded: summary.notGraded,
        completionPercentage: summary.completionPercentage,
        average: summary.average,
        highest: summary.highest,
        lowest: summary.lowest
      };
    });
    const missingMarks = missingAgg.map((row) => {
      const studentUserId = toId(row._id);
      const profile = profileByUser.get(studentUserId);
      const outstanding = row.assessmentIds.map((assessmentId) => definitionById.get(toId(assessmentId))).filter((definition) => definition !== void 0).map((definition) => ({
        assessmentId: toId(definition._id),
        title: definition.title,
        type: definition.type
      }));
      return {
        studentUserId,
        enrollmentNumber: profile?.enrollmentNumber ?? "",
        fullName: profile?.fullName ?? "",
        outstanding
      };
    }).filter((row) => row.outstanding.length > 0).sort(
      (a, b) => a.enrollmentNumber < b.enrollmentNumber ? -1 : a.enrollmentNumber > b.enrollmentNumber ? 1 : 0
    );
    return {
      offering: {
        id: offering.id,
        courseCode: offering.courseCode,
        courseTitle: offering.courseTitle,
        sectionName: offering.sectionName,
        termName: offering.termName
      },
      assessments,
      missingMarks,
      internalTotals,
      generatedAt: (/* @__PURE__ */ new Date()).toISOString()
    };
  }
  async function exportMarks(offeringId, principal) {
    const offering = await loadOfferingContext(offeringId);
    await assertInstructorScope2(principal, offeringId);
    const definitions = await AssessmentDefinitionModel.find({
      courseOfferingId: offering.objectId,
      state: { $ne: "archived" }
    }).sort({ type: 1, sequence: 1 }).lean();
    const enrolments = await EnrolmentModel.find({
      courseOfferingId: offering.objectId,
      status: "active"
    }).lean();
    const studentIds = [...new Set(enrolments.map((enrolment) => toId(enrolment.studentUserId)))];
    if (studentIds.length === 0) {
      const emptyName = `marks-${(offering.courseCode || "offering").toLowerCase()}-${slug(offering.termName)}.csv`;
      return { fileName: emptyName, csv: csvCell2("Enrollment Number") + "," + csvCell2("Student Name") };
    }
    const objectIds2 = studentIds.map((id) => new Types.ObjectId(id));
    const [rawResults, rawProfiles] = await Promise.all([
      AssessmentResultModel.find({
        courseOfferingId: offering.objectId,
        studentUserId: { $in: objectIds2 }
      }).lean(),
      StudentProfileModel.find(
        { userId: { $in: objectIds2 } },
        { userId: 1, enrollmentNumber: 1, fullName: 1 }
      ).lean()
    ]);
    const results = rawResults;
    const profileByUser = new Map(
      rawProfiles.map((profile) => [toId(profile.userId), profile])
    );
    const resolved = await resolveSchemeFor(offering);
    const totals = computeInternalTotals({
      scheme: resolved.scheme,
      definitions,
      results,
      studentUserIds: studentIds,
      profiles: profileByUser
    });
    const totalByStudent = new Map(totals.map((row) => [row.studentUserId, row]));
    const resultByKey = new Map(
      results.map((result) => [
        `${toId(result.assessmentId)}::${toId(result.studentUserId)}`,
        result
      ])
    );
    const header = [
      "Enrollment Number",
      "Student Name",
      ...definitions.map((definition) => `${definition.title} (out of ${definition.maxMarks})`),
      `Internal Total (out of ${totals[0]?.maximum ?? 0})`
    ];
    const lines = [header.map(csvCell2).join(",")];
    for (const studentUserId of [...studentIds].sort((a, b) => {
      const left = profileByUser.get(a)?.enrollmentNumber ?? "";
      const right = profileByUser.get(b)?.enrollmentNumber ?? "";
      return left < right ? -1 : left > right ? 1 : 0;
    })) {
      const profile = profileByUser.get(studentUserId);
      const cells = [
        profile?.enrollmentNumber ?? "",
        profile?.fullName ?? ""
      ];
      for (const definition of definitions) {
        cells.push(cellForResult(resultByKey.get(`${toId(definition._id)}::${studentUserId}`)));
      }
      cells.push(totalByStudent.get(studentUserId)?.achieved ?? "");
      lines.push(cells.map(csvCell2).join(","));
    }
    const fileName = `marks-${(offering.courseCode || "offering").toLowerCase()}-${slug(offering.termName)}.csv`;
    return { fileName, csv: lines.join("\r\n") };
  }
  function cellForResult(result) {
    if (!result) return "";
    switch (result.status) {
      case "graded":
        return result.marks ?? "";
      case "absent":
        return "ABSENT";
      case "not_submitted":
        return "NOT SUBMITTED";
      default:
        return "";
    }
  }
  function csvCell2(value) {
    if (value === null || value === void 0) return "";
    const text2 = String(value);
    if (/[",\r\n]/.test(text2)) return `"${text2.replace(/"/g, '""')}"`;
    return text2;
  }
  function slug(value) {
    return value.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);
  }
  async function publishedAssessmentSummary(assessmentId) {
    const definition = await AssessmentDefinitionModel.findOne({
      _id: assessmentId
    }).lean();
    if (!definition || definition.state !== "published") return null;
    const studentUserIds = (await AssessmentResultModel.find(
      { assessmentId: definition._id },
      { studentUserId: 1 }
    ).lean()).map((row) => toId(row.studentUserId));
    return {
      assessmentId: toId(definition._id),
      offeringId: toId(definition.courseOfferingId),
      termId: toId(definition.termId),
      sectionId: toId(definition.sectionId),
      programmeId: toId(definition.programmeId),
      componentKey: definition.componentKey ?? null,
      type: definition.type,
      title: definition.title,
      sequence: definition.sequence,
      maxMarks: definition.maxMarks,
      publishedAt: toIso(definition.publishedAt),
      studentUserIds
    };
  }
  return {
    resolveScheme,
    createAssessment,
    getAssessment,
    updateAssessment,
    archiveAssessment,
    listAssessments,
    getMarksGrid,
    saveResults,
    publish,
    unpublish,
    correctResult,
    listRevisions,
    studentView,
    studentOfferingView,
    offeringReport,
    internalTotalsFor,
    exportMarks,
    publishedAssessmentSummary
  };
}
var DEFINITION_RESOURCE, RESULT_RESOURCE, GRID_TTL_SECONDS, STUDENT_VIEW_FALLBACK_TTL_SECONDS, EMPTY_SUMMARY;
var init_assessments_service = __esm({
  "src/modules/assessments/assessments.service.ts"() {
    init_dist();
    init_dist2();
    init_domains();
    init_schema_conventions();
    init_app_error();
    init_mongo();
    init_serialisation();
    init_audit_service();
    init_faculty_assignment_model();
    init_course_model();
    init_course_offering_model();
    init_enrolment_model();
    init_student_profile_model();
    init_assessment_definition_model();
    init_assessment_result_model();
    init_assessment_revision_model();
    init_assessments_serialiser();
    DEFINITION_RESOURCE = "assessment_definition";
    RESULT_RESOURCE = "assessment_result";
    GRID_TTL_SECONDS = 30;
    STUDENT_VIEW_FALLBACK_TTL_SECONDS = 180;
    EMPTY_SUMMARY = {
      total: 0,
      graded: 0,
      absent: 0,
      notSubmitted: 0,
      notGraded: 0,
      average: null,
      highest: null,
      lowest: null,
      completionPercentage: null
    };
  }
});
function createAssessmentsRouter(deps) {
  const router = Router();
  const service = createAssessmentsService(deps);
  const readAny = deps.requirePermission("assessment:read:any");
  const canDefine = deps.requirePermission("assessment:define");
  router.get(
    "/assessments",
    deps.authenticate,
    readAny,
    validateQuery(listAssessmentsQuerySchema),
    async (req, res) => {
      const query = queryOf(req);
      const result = await service.listAssessments(query, principalOf(req));
      sendPaginated(
        res,
        result.items,
        buildPaginationMeta(query.page, query.pageSize, result.total)
      );
    }
  );
  router.post(
    "/assessments",
    deps.requireCsrf,
    deps.authenticate,
    canDefine,
    validateBody(createAssessmentRequestSchema),
    async (req, res) => {
      const created = await service.createAssessment(
        bodyOf(req),
        principalOf(req)
      );
      sendCreated(res, created);
    }
  );
  router.get(
    "/assessments/offerings/:offeringId/report",
    deps.authenticate,
    deps.requirePermission("report:read"),
    validateParams(offeringParamSchema),
    async (req, res) => {
      const { offeringId } = paramsOf(req);
      sendSuccess(res, await service.offeringReport(offeringId, principalOf(req)));
    }
  );
  router.get(
    "/assessments/offerings/:offeringId/export",
    deps.authenticate,
    deps.requirePermission("assessment:export"),
    validateParams(offeringParamSchema),
    async (req, res) => {
      const { offeringId } = paramsOf(req);
      const file = await service.exportMarks(offeringId, principalOf(req));
      res.setHeader("Content-Type", "text/csv; charset=utf-8");
      res.setHeader("Content-Disposition", `attachment; filename="${file.fileName}"`);
      res.setHeader("Cache-Control", "no-store");
      res.status(200).send(file.csv);
    }
  );
  router.get(
    "/assessments/:id",
    deps.authenticate,
    readAny,
    validateParams(idParamSchema),
    async (req, res) => {
      const { id } = paramsOf(req);
      sendSuccess(res, await service.getAssessment(id, principalOf(req)));
    }
  );
  router.patch(
    "/assessments/:id",
    deps.requireCsrf,
    deps.authenticate,
    canDefine,
    validateParams(idParamSchema),
    validateBody(updateAssessmentRequestSchema),
    async (req, res) => {
      const { id } = paramsOf(req);
      sendSuccess(res, await service.updateAssessment(id, bodyOf(req), principalOf(req)));
    }
  );
  router.post(
    "/assessments/:id/archive",
    deps.requireCsrf,
    deps.authenticate,
    canDefine,
    validateParams(idParamSchema),
    async (req, res) => {
      const { id } = paramsOf(req);
      await service.archiveAssessment(id, principalOf(req));
      sendSuccess(res, { id });
    }
  );
  router.get(
    "/assessments/:id/results",
    deps.authenticate,
    readAny,
    validateParams(idParamSchema),
    async (req, res) => {
      const { id } = paramsOf(req);
      sendSuccess(res, await service.getMarksGrid(id, principalOf(req)));
    }
  );
  router.put(
    "/assessments/:id/results",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("assessment:result:write"),
    deps.idempotency,
    validateParams(idParamSchema),
    validateBody(saveAssessmentResultsRequestSchema),
    async (req, res) => {
      const { id } = paramsOf(req);
      sendSuccess(res, await service.saveResults(id, bodyOf(req), principalOf(req)));
    }
  );
  router.post(
    "/assessments/:id/publish",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("assessment:result:publish"),
    deps.idempotency,
    validateParams(idParamSchema),
    validateBody(publishAssessmentRequestSchema),
    async (req, res) => {
      const { id } = paramsOf(req);
      sendSuccess(res, await service.publish(id, bodyOf(req), principalOf(req)));
    }
  );
  router.post(
    "/assessments/:id/unpublish",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("assessment:result:unpublish"),
    validateParams(idParamSchema),
    validateBody(unpublishAssessmentRequestSchema),
    async (req, res) => {
      const { id } = paramsOf(req);
      sendSuccess(res, await service.unpublish(id, bodyOf(req), principalOf(req)));
    }
  );
  router.post(
    "/assessments/:id/results/:studentUserId/correct",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("assessment:result:correct"),
    deps.idempotency,
    validateParams(resultParamSchema),
    validateBody(correctAssessmentResultRequestSchema),
    async (req, res) => {
      const { id, studentUserId } = paramsOf(req);
      sendSuccess(
        res,
        await service.correctResult(id, studentUserId, bodyOf(req), principalOf(req))
      );
    }
  );
  router.get(
    "/assessments/:id/revisions",
    deps.authenticate,
    readAny,
    validateParams(idParamSchema),
    validateQuery(listAssessmentRevisionsQuerySchema),
    async (req, res) => {
      const { id } = paramsOf(req);
      const query = queryOf(req);
      const result = await service.listRevisions(id, query, principalOf(req));
      sendPaginated(
        res,
        result.items,
        buildPaginationMeta(query.page, query.pageSize, result.total)
      );
    }
  );
  router.get(
    "/me/assessments",
    deps.authenticate,
    deps.requirePermission("assessment:read:self"),
    validateQuery(studentAssessmentsQuerySchema),
    async (req, res) => {
      const principal = principalOf(req);
      const query = queryOf(req);
      sendSuccess(
        res,
        await service.studentView({
          studentUserId: principal.userId,
          ...query.termId !== void 0 ? { termId: query.termId } : {},
          ...query.courseOfferingId !== void 0 ? { courseOfferingId: query.courseOfferingId } : {}
        })
      );
    }
  );
  router.get(
    "/me/assessments/offerings/:offeringId",
    deps.authenticate,
    deps.requirePermission("assessment:read:self"),
    validateParams(offeringParamSchema),
    async (req, res) => {
      const principal = principalOf(req);
      const { offeringId } = paramsOf(req);
      sendSuccess(
        res,
        await service.studentOfferingView({
          studentUserId: principal.userId,
          courseOfferingId: offeringId
        })
      );
    }
  );
  return router;
}
var resultParamSchema, offeringParamSchema;
var init_assessments_routes = __esm({
  "src/modules/assessments/assessments.routes.ts"() {
    init_dist();
    init_respond();
    init_validate();
    init_module_deps();
    init_assessments_service();
    resultParamSchema = idParamSchema.extend({ studentUserId: objectIdSchema });
    offeringParamSchema = z.object({ offeringId: objectIdSchema });
  }
});

// src/modules/assessments/index.ts
var assessments_exports = {};
__export(assessments_exports, {
  AssessmentDefinitionModel: () => AssessmentDefinitionModel,
  AssessmentResultModel: () => AssessmentResultModel,
  AssessmentRevisionModel: () => AssessmentRevisionModel,
  createAssessmentsRouter: () => createAssessmentsRouter,
  createAssessmentsService: () => createAssessmentsService,
  newResultsVersion: () => newResultsVersion,
  toAssessmentDefinitionDto: () => toAssessmentDefinitionDto,
  toAssessmentResultDto: () => toAssessmentResultDto,
  toAssessmentRevisionDto: () => toAssessmentRevisionDto,
  toInternalTotal: () => toInternalTotal,
  toMarksGrid: () => toMarksGrid,
  toMarksGridRow: () => toMarksGridRow,
  toRecentStudentAssessmentResult: () => toRecentStudentAssessmentResult,
  toStudentAssessmentResult: () => toStudentAssessmentResult,
  toStudentAssessmentsResponse: () => toStudentAssessmentsResponse,
  toStudentComponentView: () => toStudentComponentView,
  toStudentOfferingAssessments: () => toStudentOfferingAssessments
});
var init_assessments = __esm({
  "src/modules/assessments/index.ts"() {
    init_assessments_routes();
    init_assessments_service();
    init_assessment_definition_model();
    init_assessment_result_model();
    init_assessment_revision_model();
    init_assessments_serialiser();
  }
});

// src/modules/courses/courses.serialiser.ts
function serialiseCourse(doc, offeringCount = 0) {
  return {
    id: toId(doc._id),
    code: doc.code,
    title: doc.title,
    description: doc.description ?? null,
    department: toNamedRef(doc.departmentId),
    credits: doc.credits,
    courseType: doc.courseType,
    contactHoursPerWeek: doc.contactHoursPerWeek ?? null,
    status: doc.status,
    offeringCount,
    createdAt: requireIso(doc.createdAt),
    updatedAt: requireIso(doc.updatedAt)
  };
}
function courseTitleOf(value) {
  if (!value || typeof value !== "object") return "";
  const doc = value;
  if (typeof doc.title === "string") return doc.title;
  if (typeof doc.name === "string") return doc.name;
  return "";
}
function serialiseCourseOffering(doc, instructors = []) {
  const course = toNamedRef(doc.courseId);
  return {
    id: toId(doc._id),
    course,
    courseTitle: courseTitleOf(doc.courseId) || (course?.code ?? ""),
    credits: doc.credits,
    mode: doc.mode,
    term: toNamedRef(doc.termId),
    section: toNamedRef(doc.sectionId),
    batch: toNamedRef(doc.batchId),
    programme: toNamedRef(doc.programmeId),
    department: toNamedRef(doc.departmentId),
    instructors: instructors.filter((entry) => entry.faculty !== null).map((entry) => ({
      assignmentId: entry.assignmentId,
      faculty: entry.faculty,
      role: entry.role,
      assignedAt: requireIso(entry.assignedAt)
    })),
    enrolledCount: doc.enrolledCount ?? 0,
    assessmentSchemeOverride: doc.assessmentSchemeOverride ?? null,
    attendancePolicyOverrideId: toIdOrNullValue(doc.attendancePolicyOverrideId),
    status: doc.status,
    createdAt: requireIso(doc.createdAt),
    updatedAt: requireIso(doc.updatedAt)
  };
}
function toIdOrNullValue(value) {
  const id = toId(value);
  return id.length === 0 ? null : id;
}
var init_courses_serialiser = __esm({
  "src/modules/courses/courses.serialiser.ts"() {
    init_serialisation();
  }
});

// src/modules/courses/courses.service.ts
var courses_service_exports = {};
__export(courses_service_exports, {
  createCoursesService: () => createCoursesService,
  loadActiveFacultyProfile: () => loadActiveFacultyProfile,
  resolveEffectiveSchemeForOffering: () => resolveEffectiveSchemeForOffering
});
async function resolveEffectiveSchemeForOffering(deps, offering) {
  if (offering.assessmentSchemeOverride) {
    return {
      scheme: offering.assessmentSchemeOverride,
      source: "course_offering",
      schemeId: toId(offering._id),
      schemeName: "Offering override"
    };
  }
  return deps.settings.resolveAssessmentScheme({
    courseOfferingId: toId(offering._id),
    programmeId: toId(offering.programmeId)
  });
}
async function loadActiveFacultyProfile(deps, facultyUserId) {
  const profiles = deps.mongo.connection.collection(COLLECTIONS.facultyProfiles);
  return profiles.findOne(
    { userId: new Types.ObjectId(facultyUserId), status: "active" },
    { projection: { userId: 1, departmentId: 1, status: 1, employeeCode: 1, fullName: 1 } }
  );
}
function createCoursesService(deps) {
  const { logger: logger2, mongo } = deps;
  function invalidationPlan() {
    return {
      groups: [CACHE_GROUPS.attendance, CACHE_GROUPS.assessments, CACHE_GROUPS.dashboards, CACHE_GROUPS.users]
    };
  }
  async function offeringCounts(courseIds) {
    const counts = /* @__PURE__ */ new Map();
    if (courseIds.length === 0) return counts;
    const rows = await CourseOfferingModel.aggregate([
      { $match: { courseId: { $in: courseIds }, status: "active" } },
      { $group: { _id: "$courseId", count: { $sum: 1 } } }
    ]);
    for (const row of rows) counts.set(toId(row._id), row.count);
    return counts;
  }
  async function listCourses(query) {
    const filter = {};
    if (query.departmentId) filter["departmentId"] = new Types.ObjectId(query.departmentId);
    if (query.courseType) filter["courseType"] = query.courseType;
    if (query.status) filter["status"] = query.status;
    if (query.search) {
      filter["$text"] = { $search: normaliseSearchTerm(query.search) };
    }
    const sortBy = COURSE_SORT_FIELDS.includes(query.sortBy) ? query.sortBy : "code";
    const sort = { [sortBy]: query.sortDir === "asc" ? 1 : -1 };
    const skip = (query.page - 1) * query.pageSize;
    const [docs, total] = await Promise.all([
      CourseModel.find(filter).populate("departmentId", "code name").sort(sort).skip(skip).limit(query.pageSize).lean(),
      CourseModel.countDocuments(filter)
    ]);
    const counts = await offeringCounts(docs.map((doc) => doc._id));
    return {
      items: docs.map((doc) => serialiseCourse(doc, counts.get(toId(doc._id)) ?? 0)),
      total
    };
  }
  async function loadCourse(id) {
    const doc = await CourseModel.findById(id).populate("departmentId", "code name").lean();
    if (!doc) throw notFound("Course", id);
    return doc;
  }
  async function getCourse(id) {
    const doc = await loadCourse(id);
    const counts = await offeringCounts([doc["_id"]]);
    return serialiseCourse(doc, counts.get(id) ?? 0);
  }
  async function createCourse(input, actorUserId) {
    const department = await mongo.connection.collection(COLLECTIONS.departments).findOne({ _id: new Types.ObjectId(input.departmentId), status: "active" }, { projection: { _id: 1 } });
    if (!department) throw referentialIntegrity("The selected department does not exist or has been archived");
    let createdId;
    try {
      const created = await CourseModel.create({
        code: input.code,
        title: input.title,
        description: input.description ?? null,
        departmentId: new Types.ObjectId(input.departmentId),
        credits: input.credits,
        courseType: input.courseType,
        contactHoursPerWeek: input.contactHoursPerWeek ?? null,
        createdBy: actorUserId,
        updatedBy: actorUserId
      });
      createdId = toId(created._id);
    } catch (error) {
      if (error.code === 11e3) {
        throw duplicateRecord(`A course with the code ${input.code} already exists`);
      }
      throw error;
    }
    await deps.audit.record({
      action: "course.created",
      resourceType: "course",
      resourceId: createdId,
      resourceLabel: input.code,
      actor: { userId: actorUserId },
      changes: diffFields({}, input)
    });
    await deps.cache.invalidate(invalidationPlan());
    return getCourse(createdId);
  }
  async function updateCourse(id, input, actorUserId) {
    const before = await CourseModel.findById(id).lean();
    if (!before) throw notFound("Course", id);
    if (input.departmentId) {
      const department = await mongo.connection.collection(COLLECTIONS.departments).findOne(
        { _id: new Types.ObjectId(input.departmentId), status: "active" },
        { projection: { _id: 1 } }
      );
      if (!department) throw referentialIntegrity("The selected department does not exist or has been archived");
    }
    const patch = {};
    const assign = (field, value) => {
      if (value !== void 0) patch[field] = value;
    };
    assign("code", input.code);
    assign("title", input.title);
    assign("description", input.description);
    assign("departmentId", input.departmentId && new Types.ObjectId(input.departmentId));
    assign("credits", input.credits);
    assign("courseType", input.courseType);
    assign("contactHoursPerWeek", input.contactHoursPerWeek);
    patch["updatedBy"] = actorUserId;
    try {
      await CourseModel.updateOne({ _id: new Types.ObjectId(id) }, { $set: patch });
    } catch (error) {
      if (error.code === 11e3) {
        throw duplicateRecord("Another course already uses this code");
      }
      throw error;
    }
    await deps.audit.record({
      action: "course.updated",
      resourceType: "course",
      resourceId: id,
      resourceLabel: String(before.code),
      actor: { userId: actorUserId },
      changes: diffFields(before, patch)
    });
    await deps.cache.invalidate(invalidationPlan());
    return getCourse(id);
  }
  async function archiveCourse(id, reason, actorUserId) {
    const before = await CourseModel.findById(id).lean();
    if (!before) throw notFound("Course", id);
    const activeOfferings = await CourseOfferingModel.countDocuments({ courseId: before._id, status: "active" });
    if (activeOfferings > 0) {
      throw referentialIntegrity(
        `Cannot archive course ${before.code} while it has ${activeOfferings} active course offering(s). Archive those offerings first.`
      );
    }
    const patch = {
      status: "archived",
      archivedAt: /* @__PURE__ */ new Date(),
      archivedBy: actorUserId ? new Types.ObjectId(actorUserId) : null,
      archiveReason: reason,
      updatedBy: actorUserId
    };
    await CourseModel.updateOne({ _id: before._id }, { $set: patch });
    await deps.audit.record({
      action: "course.archived",
      resourceType: "course",
      resourceId: id,
      resourceLabel: before.code,
      actor: { userId: actorUserId },
      reason,
      changes: diffFields(before, patch)
    });
    await deps.cache.invalidate(invalidationPlan());
    return getCourse(id);
  }
  async function loadInstructors(offeringIds) {
    const grouped = /* @__PURE__ */ new Map();
    if (offeringIds.length === 0) return grouped;
    const rows = await FacultyAssignmentModel.aggregate([
      {
        $match: {
          courseOfferingId: { $in: offeringIds.map((id) => new Types.ObjectId(id)) },
          isActive: true
        }
      },
      {
        $lookup: {
          from: COLLECTIONS.facultyProfiles,
          localField: "facultyUserId",
          foreignField: "userId",
          as: "profile"
        }
      },
      { $unwind: { path: "$profile", preserveNullAndEmptyArrays: true } },
      {
        $lookup: {
          from: COLLECTIONS.users,
          localField: "facultyUserId",
          foreignField: "_id",
          as: "account"
        }
      },
      { $unwind: { path: "$account", preserveNullAndEmptyArrays: true } },
      {
        $project: {
          courseOfferingId: 1,
          facultyUserId: 1,
          role: 1,
          assignedAt: 1,
          fullName: { $ifNull: ["$profile.fullName", "$account.name"] },
          email: "$account.email",
          photoUrl: { $ifNull: ["$profile.photoUrl", "$account.photoUrl"] }
        }
      },
      { $sort: { assignedAt: 1 } }
    ]);
    for (const row of rows) {
      const list = grouped.get(toId(row.courseOfferingId)) ?? [];
      list.push({
        assignmentId: toId(row._id),
        faculty: {
          id: toId(row.facultyUserId),
          name: row.fullName ?? "",
          email: row.email ?? null,
          photoUrl: row.photoUrl ?? null
        },
        role: row.role,
        assignedAt: row.assignedAt
      });
      grouped.set(toId(row.courseOfferingId), list);
    }
    for (const list of grouped.values()) {
      list.sort((a, b) => {
        const byRole = ROLE_RANK[a.role] - ROLE_RANK[b.role];
        if (byRole !== 0) return byRole;
        return new Date(a.assignedAt).getTime() - new Date(b.assignedAt).getTime();
      });
    }
    return grouped;
  }
  async function loadOffering(id) {
    const doc = await CourseOfferingModel.find({ _id: new Types.ObjectId(id) }).populate("courseId", "code title").populate("termId", "code name").populate("sectionId", "code name").populate("batchId", "code name").populate("programmeId", "code name").populate("departmentId", "code name").lean();
    const row = doc[0];
    if (!row) throw notFound("Course offering", id);
    const instructors = await loadInstructors([id]);
    return serialiseCourseOffering(
      row,
      instructors.get(id) ?? []
    );
  }
  async function offeringIdsForFaculty(userId) {
    const rows = await FacultyAssignmentModel.find({
      facultyUserId: new Types.ObjectId(userId),
      isActive: true
    }).select("courseOfferingId").lean();
    return rows.map((row) => row.courseOfferingId);
  }
  async function listOfferings(query, principal) {
    const filter = {};
    if (query.termId) filter["termId"] = new Types.ObjectId(query.termId);
    if (query.sectionId) filter["sectionId"] = new Types.ObjectId(query.sectionId);
    if (query.programmeId) filter["programmeId"] = new Types.ObjectId(query.programmeId);
    if (query.courseId) filter["courseId"] = new Types.ObjectId(query.courseId);
    if (query.status) filter["status"] = query.status;
    const scopeSets = [];
    if (query.mine) scopeSets.push(await offeringIdsForFaculty(principal.userId));
    if (query.facultyUserId) scopeSets.push(await offeringIdsForFaculty(query.facultyUserId));
    if (scopeSets.length > 0) {
      const [first, ...rest] = scopeSets;
      let scoped = first;
      for (const next of rest) {
        const allowed = new Set(next.map((id) => toId(id)));
        scoped = scoped.filter((id) => allowed.has(toId(id)));
      }
      filter["_id"] = { $in: scoped };
    }
    const sortBy = query.sortBy === "updatedAt" ? "updatedAt" : "createdAt";
    const sort = { [sortBy]: query.sortDir === "asc" ? 1 : -1 };
    const skip = (query.page - 1) * query.pageSize;
    const [docs, total] = await Promise.all([
      CourseOfferingModel.find(filter).sort(sort).skip(skip).limit(query.pageSize).populate("courseId", "code title").populate("termId", "code name").populate("sectionId", "code name").populate("batchId", "code name").populate("programmeId", "code name").populate("departmentId", "code name").lean(),
      CourseOfferingModel.countDocuments(filter)
    ]);
    const instructors = await loadInstructors(docs.map((doc) => toId(doc._id)));
    return {
      items: docs.map(
        (doc) => serialiseCourseOffering(
          doc,
          instructors.get(toId(doc._id)) ?? []
        )
      ),
      total
    };
  }
  async function createOffering(input, actorUserId) {
    const createdId = await withTransaction(
      mongo,
      async (session) => {
        const [course, term, section] = await Promise.all([
          CourseModel.findById(input.courseId).select("code credits departmentId status").lean(),
          AcademicTermModel.findById(input.termId).select("code status").lean(),
          SectionModel.findById(input.sectionId).select("code batchId programmeId status").lean()
        ]);
        if (!course) throw referentialIntegrity("The selected course does not exist");
        if (course.status !== "active") throw referentialIntegrity(`Course ${course.code} has been archived`);
        if (!term) throw referentialIntegrity("The selected academic term does not exist");
        if (!section) throw referentialIntegrity("The selected section does not exist");
        if (section.status !== "active") {
          throw referentialIntegrity(`Section ${section.code} has been archived`);
        }
        if (input.attendancePolicyOverrideId) {
          const policy = await mongo.connection.collection(COLLECTIONS.attendancePolicies).findOne(
            { _id: new Types.ObjectId(input.attendancePolicyOverrideId), status: "active" },
            { projection: { _id: 1 } }
          );
          if (!policy) throw referentialIntegrity("The selected attendance policy does not exist");
        }
        const override = input.assessmentSchemeOverride ? assessmentSchemeSchema.parse(input.assessmentSchemeOverride) : null;
        const document = {
          courseId: new Types.ObjectId(input.courseId),
          termId: new Types.ObjectId(input.termId),
          sectionId: new Types.ObjectId(input.sectionId),
          programmeId: section.programmeId,
          batchId: section.batchId,
          departmentId: course.departmentId,
          mode: input.mode,
          credits: input.credits ?? course.credits,
          assessmentSchemeOverride: override,
          attendancePolicyOverrideId: input.attendancePolicyOverrideId ? new Types.ObjectId(input.attendancePolicyOverrideId) : null,
          enrolledCount: 0,
          createdBy: actorUserId,
          updatedBy: actorUserId
        };
        let created;
        try {
          created = session ? (await CourseOfferingModel.create([document], { session }))[0] : await CourseOfferingModel.create(document);
        } catch (error) {
          if (error.code === 11e3) {
            throw duplicateRecord(
              "This course is already offered to this section in this term with the same mode"
            );
          }
          throw error;
        }
        const createdOid = created._id;
        const seenRoles = /* @__PURE__ */ new Set();
        for (const entry of input.facultyAssignments ?? []) {
          if (seenRoles.has(entry.role)) {
            throw validationError("Only one instructor may hold each role on an offering", [
              {
                path: "facultyAssignments",
                code: "custom",
                message: "Duplicate instructor role"
              }
            ]);
          }
          seenRoles.add(entry.role);
          const profile = await loadActiveFacultyProfile(deps, entry.facultyUserId);
          if (!profile) {
            throw referentialIntegrity(
              "The selected faculty member does not have an active faculty profile"
            );
          }
          const assignment = {
            courseOfferingId: createdOid,
            facultyUserId: new Types.ObjectId(entry.facultyUserId),
            departmentId: profile.departmentId,
            role: entry.role,
            assignedAt: /* @__PURE__ */ new Date(),
            assignedBy: actorUserId ? new Types.ObjectId(actorUserId) : null,
            isActive: true
          };
          if (session) await FacultyAssignmentModel.create([assignment], { session });
          else await FacultyAssignmentModel.create(assignment);
          await deps.audit.record({
            action: "faculty_assignment.created",
            resourceType: "faculty_assignment",
            resourceId: entry.facultyUserId,
            actor: { userId: actorUserId },
            changes: [
              { field: "courseOfferingId", before: null, after: toId(createdOid) },
              { field: "role", before: null, after: entry.role }
            ],
            session
          });
        }
        await deps.audit.record({
          action: "offering.created",
          resourceType: "course_offering",
          resourceId: toId(createdOid),
          resourceLabel: `${course.code}/${section.code}`,
          actor: { userId: actorUserId },
          changes: diffFields({}, {
            courseId: input.courseId,
            termId: input.termId,
            sectionId: input.sectionId,
            mode: document.mode,
            credits: document.credits
          }),
          session
        });
        return toId(createdOid);
      },
      { logger: logger2, label: "courses.createOffering" }
    );
    await deps.cache.invalidate(invalidationPlan());
    return loadOffering(createdId);
  }
  async function updateOffering(id, input, actorUserId) {
    const before = await CourseOfferingModel.findById(id).lean();
    if (!before) throw notFound("Course offering", id);
    if (input.attendancePolicyOverrideId) {
      const policy = await mongo.connection.collection(COLLECTIONS.attendancePolicies).findOne(
        { _id: new Types.ObjectId(input.attendancePolicyOverrideId), status: "active" },
        { projection: { _id: 1 } }
      );
      if (!policy) throw referentialIntegrity("The selected attendance policy does not exist");
    }
    const patch = {};
    if (input.mode !== void 0) patch["mode"] = input.mode;
    if (input.credits !== void 0) patch["credits"] = input.credits;
    if (input.assessmentSchemeOverride !== void 0) {
      patch["assessmentSchemeOverride"] = input.assessmentSchemeOverride ? assessmentSchemeSchema.parse(input.assessmentSchemeOverride) : null;
    }
    if (input.attendancePolicyOverrideId !== void 0) {
      patch["attendancePolicyOverrideId"] = input.attendancePolicyOverrideId ? new Types.ObjectId(input.attendancePolicyOverrideId) : null;
    }
    patch["updatedBy"] = actorUserId;
    await CourseOfferingModel.updateOne({ _id: new Types.ObjectId(id) }, { $set: patch });
    await deps.audit.record({
      action: "offering.updated",
      resourceType: "course_offering",
      resourceId: id,
      resourceLabel: toId(before.courseId),
      actor: { userId: actorUserId },
      changes: diffFields(before, patch)
    });
    await deps.cache.invalidate(invalidationPlan());
    return loadOffering(id);
  }
  async function archiveOffering(id, reason, actorUserId) {
    const before = await CourseOfferingModel.findById(id).lean();
    if (!before) throw notFound("Course offering", id);
    const activeEnrolments = await mongo.connection.collection(COLLECTIONS.enrolments).countDocuments({ courseOfferingId: before._id, status: "active" });
    if (activeEnrolments > 0) {
      throw referentialIntegrity(
        `Cannot archive this offering while ${activeEnrolments} student(s) are still actively enrolled. Drop or complete those enrolments first.`
      );
    }
    const patch = {
      status: "archived",
      archivedAt: /* @__PURE__ */ new Date(),
      archivedBy: actorUserId ? new Types.ObjectId(actorUserId) : null,
      archiveReason: reason,
      updatedBy: actorUserId
    };
    await CourseOfferingModel.updateOne({ _id: before._id }, { $set: patch });
    await deps.audit.record({
      action: "offering.archived",
      resourceType: "course_offering",
      resourceId: id,
      actor: { userId: actorUserId },
      reason,
      changes: diffFields(before, patch)
    });
    await deps.cache.invalidate(invalidationPlan());
    return loadOffering(id);
  }
  async function isActiveInstructor(offeringId, userId) {
    const exists = await FacultyAssignmentModel.exists({
      courseOfferingId: new Types.ObjectId(offeringId),
      facultyUserId: new Types.ObjectId(userId),
      isActive: true
    });
    return Boolean(exists);
  }
  async function buildRoster(offering, offeringId, query) {
    const match = { courseOfferingId: new Types.ObjectId(offeringId) };
    if (!query.includeDropped) match["status"] = "active";
    const pipeline = [
      { $match: match },
      {
        $lookup: {
          from: COLLECTIONS.studentProfiles,
          localField: "studentUserId",
          foreignField: "userId",
          as: "student"
        }
      },
      { $unwind: { path: "$student", preserveNullAndEmptyArrays: true } },
      {
        $lookup: {
          from: COLLECTIONS.sections,
          localField: "sectionId",
          foreignField: "_id",
          as: "section"
        }
      },
      { $unwind: { path: "$section", preserveNullAndEmptyArrays: true } }
    ];
    if (query.search) {
      const term = query.search.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      pipeline.push({
        $match: {
          $or: [
            { "student.fullName": { $regex: term, $options: "i" } },
            { "student.enrollmentNumber": { $regex: term, $options: "i" } }
          ]
        }
      });
    }
    pipeline.push(
      {
        $project: {
          enrolmentId: "$_id",
          studentUserId: 1,
          enrollmentNumber: "$student.enrollmentNumber",
          fullName: "$student.fullName",
          photoUrl: "$student.photoUrl",
          sectionName: "$section.name",
          status: 1,
          rollNumber: "$student.rollNumber"
        }
      },
      { $sort: { rollNumber: 1, enrollmentNumber: 1 } }
    );
    const rows = await mongo.connection.collection(COLLECTIONS.enrolments).aggregate(pipeline).toArray();
    const students = rows.map((row) => ({
      enrolmentId: toId(row._id),
      studentUserId: toId(row.studentUserId),
      enrollmentNumber: typeof row.enrollmentNumber === "string" ? row.enrollmentNumber : "",
      fullName: typeof row.fullName === "string" ? row.fullName : "",
      photoUrl: typeof row.photoUrl === "string" ? row.photoUrl : null,
      sectionName: typeof row.sectionName === "string" ? row.sectionName : null,
      status: row.status,
      rollNumber: typeof row.rollNumber === "string" ? row.rollNumber : null
    }));
    const rosterOffering = {
      id: offering.id,
      courseCode: offering.course?.code ?? "",
      courseTitle: offering.courseTitle,
      termName: offering.term?.name ?? "",
      sectionName: offering.section?.name ?? "",
      credits: offering.credits
    };
    return { offering: rosterOffering, students, total: students.length };
  }
  async function getOfferingRoster(offeringId, principal, query) {
    const offering = await loadOffering(offeringId);
    const assigned = await isActiveInstructor(offeringId, principal.userId);
    const isAdministrator2 = principal.primaryRole === "admin" || principal.roles.includes("admin");
    if (!assigned && !(isAdministrator2 && hasPermission(principal.permissions, "attendance:read:any"))) {
      throw scopeDenied("You are not assigned to this course offering");
    }
    const cached = await deps.cache.getOrLoad(
      {
        group: CACHE_GROUPS.users,
        domain: userDomains.roster(offeringId),
        parts: [query.includeDropped, query.search ?? ""]
      },
      {
        ttlSeconds: deps.env.CACHE_ACADEMIC_METADATA_TTL_SECONDS,
        load: () => buildRoster(offering, offeringId, query)
      }
    );
    return { ...cached.value, generatedAt: (/* @__PURE__ */ new Date()).toISOString() };
  }
  async function resolveScheme(offeringId) {
    const offering = await CourseOfferingModel.findById(offeringId).select("assessmentSchemeOverride programmeId").lean();
    if (!offering) throw notFound("Course offering", offeringId);
    return resolveEffectiveSchemeForOffering(deps, {
      _id: offering._id,
      programmeId: offering.programmeId,
      assessmentSchemeOverride: offering.assessmentSchemeOverride
    });
  }
  return {
    listCourses,
    getCourse,
    createCourse,
    updateCourse,
    archiveCourse,
    listOfferings,
    getOffering: loadOffering,
    createOffering,
    updateOffering,
    archiveOffering,
    getOfferingRoster,
    resolveEffectiveSchemeForOffering: resolveScheme,
    isActiveInstructor
  };
}
var ROLE_RANK;
var init_courses_service = __esm({
  "src/modules/courses/courses.service.ts"() {
    init_dist();
    init_domains();
    init_app_error();
    init_mongo();
    init_schema_conventions();
    init_serialisation();
    init_audit_service();
    init_academic_model();
    init_course_model();
    init_course_offering_model();
    init_faculty_assignment_model();
    init_courses_serialiser();
    ROLE_RANK = { primary: 0, co_faculty: 1 };
  }
});
function withSession2(session, options) {
  return session ? { ...options, session } : options;
}
function createAssignmentsService(deps) {
  const { logger: logger2, mongo } = deps;
  function conflictMessage(role) {
    return role === "primary" ? "This offering already has a primary instructor" : "This offering already has a co-instructor";
  }
  function invalidationPlan() {
    return {
      groups: [
        CACHE_GROUPS.attendance,
        CACHE_GROUPS.assessments,
        CACHE_GROUPS.dashboards,
        CACHE_GROUPS.users
      ]
    };
  }
  async function assign(input, actorUserId) {
    const createdId = await withTransaction(
      mongo,
      async (session) => {
        const offering = await CourseOfferingModel.findById(input.courseOfferingId).select("courseId status").lean();
        if (!offering) throw referentialIntegrity("The selected course offering does not exist");
        if (offering.status !== "active") {
          throw referentialIntegrity("The selected course offering has been archived");
        }
        const profile = await loadActiveFacultyProfile(deps, input.facultyUserId);
        if (!profile) {
          throw referentialIntegrity("The selected faculty member does not have an active faculty profile");
        }
        const existing = await FacultyAssignmentModel.findOne({
          courseOfferingId: new Types.ObjectId(input.courseOfferingId),
          role: input.role,
          isActive: true
        }).lean();
        if (existing) {
          if (toId(existing.facultyUserId) === input.facultyUserId) {
            throw conflict(
              `${profile.fullName ?? "This faculty member"} already holds the ${FACULTY_ASSIGNMENT_ROLE_LABELS[input.role].toLowerCase()} role on this offering`
            );
          }
          if (!input.replaceExisting) {
            throw conflict(conflictMessage(input.role));
          }
          const endedPatch = {
            isActive: false,
            endedAt: /* @__PURE__ */ new Date(),
            endedBy: actorUserId ? new Types.ObjectId(actorUserId) : null,
            endReason: "replaced"
          };
          await FacultyAssignmentModel.updateOne(
            { _id: existing._id },
            { $set: endedPatch },
            withSession2(session, {})
          );
          await deps.audit.record({
            action: "faculty_assignment.ended",
            resourceType: "faculty_assignment",
            resourceId: toId(existing._id),
            actor: { userId: actorUserId },
            reason: "replaced",
            changes: diffFields(existing, endedPatch),
            session
          });
        }
        const document = {
          courseOfferingId: new Types.ObjectId(input.courseOfferingId),
          facultyUserId: new Types.ObjectId(input.facultyUserId),
          departmentId: profile.departmentId,
          role: input.role,
          assignedAt: /* @__PURE__ */ new Date(),
          assignedBy: actorUserId ? new Types.ObjectId(actorUserId) : null,
          isActive: true
        };
        let created;
        try {
          created = session ? (await FacultyAssignmentModel.create([document], { session }))[0] : await FacultyAssignmentModel.create(document);
        } catch (error) {
          if (error.code === 11e3) {
            throw conflict(conflictMessage(input.role));
          }
          throw error;
        }
        await deps.audit.record({
          action: "faculty_assignment.created",
          resourceType: "faculty_assignment",
          resourceId: toId(created._id),
          resourceLabel: profile.fullName ?? toId(created._id),
          actor: { userId: actorUserId },
          changes: diffFields({}, document),
          session
        });
        return toId(created._id);
      },
      { logger: logger2, label: "assignments.assign" }
    );
    await deps.cache.invalidate(invalidationPlan());
    return loadAssignment(createdId);
  }
  async function end(assignmentId, input, actorUserId) {
    await withTransaction(
      mongo,
      async (session) => {
        const before = await FacultyAssignmentModel.findById(assignmentId).lean();
        if (!before) throw notFound("Faculty assignment", assignmentId);
        if (!before.isActive) throw invalidStateTransition("This assignment has already ended");
        const patch = {
          isActive: false,
          endedAt: input.effectiveFrom ? new Date(input.effectiveFrom) : /* @__PURE__ */ new Date(),
          endedBy: actorUserId ? new Types.ObjectId(actorUserId) : null,
          endReason: input.reason
        };
        await FacultyAssignmentModel.updateOne(
          { _id: before._id },
          { $set: patch },
          withSession2(session, {})
        );
        await deps.audit.record({
          action: "faculty_assignment.ended",
          resourceType: "faculty_assignment",
          resourceId: assignmentId,
          actor: { userId: actorUserId },
          reason: input.reason,
          changes: diffFields(before, patch),
          session
        });
      },
      { logger: logger2, label: "assignments.end" }
    );
    await deps.cache.invalidate(invalidationPlan());
    return loadAssignment(assignmentId);
  }
  async function loadAssignment(id) {
    const rows = await listAssignmentsByIds([id]);
    const row = rows[0];
    if (!row) throw notFound("Faculty assignment", id);
    return row;
  }
  async function listAssignmentsByIds(ids) {
    if (ids.length === 0) return [];
    const rows = await FacultyAssignmentModel.aggregate(buildPipeline({ _id: { $in: ids.map((id) => new Types.ObjectId(id)) } }, 0, 0));
    return rows.map(serialiseAssignmentRow);
  }
  function buildPipeline(match, skip, limit) {
    const pipeline = [
      { $match: match },
      { $sort: { assignedAt: -1 } }
    ];
    if (skip > 0) pipeline.push({ $skip: skip });
    if (limit > 0) pipeline.push({ $limit: limit });
    pipeline.push(
      {
        $lookup: {
          from: COLLECTIONS.courseOfferings,
          localField: "courseOfferingId",
          foreignField: "_id",
          as: "offering"
        }
      },
      { $unwind: { path: "$offering", preserveNullAndEmptyArrays: true } },
      {
        $lookup: {
          from: COLLECTIONS.courses,
          localField: "offering.courseId",
          foreignField: "_id",
          as: "course"
        }
      },
      { $unwind: { path: "$course", preserveNullAndEmptyArrays: true } },
      {
        $lookup: {
          from: COLLECTIONS.academicTerms,
          localField: "offering.termId",
          foreignField: "_id",
          as: "term"
        }
      },
      { $unwind: { path: "$term", preserveNullAndEmptyArrays: true } },
      {
        $lookup: {
          from: COLLECTIONS.sections,
          localField: "offering.sectionId",
          foreignField: "_id",
          as: "section"
        }
      },
      { $unwind: { path: "$section", preserveNullAndEmptyArrays: true } },
      {
        $lookup: {
          from: COLLECTIONS.facultyProfiles,
          localField: "facultyUserId",
          foreignField: "userId",
          as: "profile"
        }
      },
      { $unwind: { path: "$profile", preserveNullAndEmptyArrays: true } },
      {
        $lookup: {
          from: COLLECTIONS.users,
          localField: "facultyUserId",
          foreignField: "_id",
          as: "account"
        }
      },
      { $unwind: { path: "$account", preserveNullAndEmptyArrays: true } },
      {
        $lookup: {
          from: COLLECTIONS.departments,
          localField: "departmentId",
          foreignField: "_id",
          as: "department"
        }
      },
      { $unwind: { path: "$department", preserveNullAndEmptyArrays: true } },
      {
        $lookup: {
          from: COLLECTIONS.users,
          localField: "assignedBy",
          foreignField: "_id",
          as: "assignedByUser"
        }
      },
      { $unwind: { path: "$assignedByUser", preserveNullAndEmptyArrays: true } },
      {
        $project: {
          courseOfferingId: 1,
          facultyUserId: 1,
          departmentId: 1,
          role: 1,
          assignedAt: 1,
          assignedBy: 1,
          isActive: 1,
          createdAt: 1,
          courseCode: "$course.code",
          courseTitle: "$course.title",
          termName: "$term.name",
          sectionName: "$section.name",
          facultyName: { $ifNull: ["$profile.fullName", "$account.name"] },
          facultyEmail: "$account.email",
          facultyPhotoUrl: { $ifNull: ["$profile.photoUrl", "$account.photoUrl"] },
          department: 1,
          assignedByUser: 1
        }
      }
    );
    return pipeline;
  }
  function serialiseAssignmentRow(row) {
    const faculty = {
      id: toId(row.facultyUserId),
      name: row.facultyName ?? "",
      email: row.facultyEmail ?? null,
      photoUrl: row.facultyPhotoUrl ?? null
    };
    const department = row.department ? toNamedRef({ _id: row.departmentId, code: row.department.code, name: row.department.name }) : null;
    const assignedBy = row.assignedBy && row.assignedByUser ? {
      id: toId(row.assignedBy),
      name: row.assignedByUser.name ?? "",
      email: row.assignedByUser.email ?? null,
      photoUrl: row.assignedByUser.photoUrl ?? null
    } : null;
    return {
      id: toId(row._id),
      offering: {
        id: toId(row.courseOfferingId),
        courseCode: row.courseCode ?? "",
        courseTitle: row.courseTitle ?? "",
        termName: row.termName ?? "",
        sectionName: row.sectionName ?? ""
      },
      faculty,
      facultyDepartment: department,
      role: row.role,
      assignedAt: requireIso(row.assignedAt),
      assignedBy,
      isActive: row.isActive,
      createdAt: requireIso(row.createdAt)
    };
  }
  async function list(query) {
    const match = {};
    if (query.courseOfferingId) match["courseOfferingId"] = new Types.ObjectId(query.courseOfferingId);
    if (query.facultyUserId) match["facultyUserId"] = new Types.ObjectId(query.facultyUserId);
    if (query.departmentId) match["departmentId"] = new Types.ObjectId(query.departmentId);
    if (query.role) match["role"] = query.role;
    if (query.activeOnly) match["isActive"] = true;
    if (query.termId) {
      const offerings = await CourseOfferingModel.find({ termId: new Types.ObjectId(query.termId) }).select("_id").lean();
      match["courseOfferingId"] = { $in: offerings.map((row) => row._id) };
    }
    const skip = (query.page - 1) * query.pageSize;
    const [rows, total] = await Promise.all([
      FacultyAssignmentModel.aggregate(buildPipeline(match, skip, query.pageSize)),
      FacultyAssignmentModel.countDocuments(match)
    ]);
    return { items: rows.map(serialiseAssignmentRow), total };
  }
  async function isActiveInstructor(offeringId, userId) {
    const exists = await FacultyAssignmentModel.exists({
      courseOfferingId: new Types.ObjectId(offeringId),
      facultyUserId: new Types.ObjectId(userId),
      isActive: true
    });
    return Boolean(exists);
  }
  return { assign, end, list, isActiveInstructor };
}
var init_assignments_service = __esm({
  "src/modules/assignments/assignments.service.ts"() {
    init_dist();
    init_domains();
    init_schema_conventions();
    init_app_error();
    init_mongo();
    init_serialisation();
    init_audit_service();
    init_course_offering_model();
    init_courses_service();
    init_faculty_assignment_model();
  }
});
function createAssignmentsRouter(deps) {
  const router = Router();
  const service = createAssignmentsService(deps);
  router.get(
    "/faculty-assignments",
    deps.authenticate,
    deps.requirePermission("assignment:read"),
    validateQuery(listFacultyAssignmentsQuerySchema),
    handle2(async (req, res) => {
      const query = queryOf(req);
      const result = await service.list(query);
      sendPaginated(
        res,
        result.items,
        buildPaginationMeta(query.page, query.pageSize, result.total)
      );
    })
  );
  router.post(
    "/faculty-assignments",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("assignment:manage"),
    validateBody(createFacultyAssignmentRequestSchema),
    handle2(async (req, res) => {
      const created = await service.assign(
        bodyOf(req),
        principalOf(req).userId
      );
      sendCreated(res, created);
    })
  );
  router.post(
    "/faculty-assignments/:id/end",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("assignment:manage"),
    validateParams(idParamSchema),
    validateBody(endFacultyAssignmentRequestSchema),
    handle2(async (req, res) => {
      const { id } = paramsOf(req);
      const ended = await service.end(
        id,
        bodyOf(req),
        principalOf(req).userId
      );
      sendSuccess(res, ended);
    })
  );
  return router;
}
var handle2;
var init_assignments_routes = __esm({
  "src/modules/assignments/assignments.routes.ts"() {
    init_dist();
    init_respond();
    init_validate();
    init_module_deps();
    init_assignments_service();
    handle2 = (fn) => (req, res, next) => {
      fn(req, res).catch(next);
    };
  }
});

// src/modules/assignments/index.ts
var assignments_exports = {};
__export(assignments_exports, {
  FacultyAssignmentModel: () => FacultyAssignmentModel,
  createAssignmentsRouter: () => createAssignmentsRouter,
  createAssignmentsService: () => createAssignmentsService
});
var init_assignments = __esm({
  "src/modules/assignments/index.ts"() {
    init_assignments_service();
    init_assignments_routes();
    init_faculty_assignment_model();
  }
});

// src/modules/attendance/attendance-record.model.ts
var attendance_record_model_exports = {};
__export(attendance_record_model_exports, {
  AttendanceRecordModel: () => AttendanceRecordModel
});
var attendanceRecordSchema, AttendanceRecordModel;
var init_attendance_record_model = __esm({
  "src/modules/attendance/attendance-record.model.ts"() {
    init_dist();
    init_schema_conventions();
    attendanceRecordSchema = new Schema(
      {
        sessionId: { type: "ObjectId", ref: "AttendanceSession", required: true },
        courseOfferingId: { type: "ObjectId", ref: "CourseOffering", required: true },
        sectionId: { type: "ObjectId", ref: "Section", required: true },
        termId: { type: "ObjectId", ref: "AcademicTerm", required: true },
        studentUserId: { type: "ObjectId", ref: "User", required: true },
        enrolmentId: { type: "ObjectId", ref: "Enrolment", required: true },
        status: {
          type: String,
          required: true,
          enum: ATTENDANCE_STATUSES
        },
        markedAt: { type: Date, required: true, default: () => /* @__PURE__ */ new Date() },
        markedByUserId: { type: "ObjectId", ref: "User", default: null },
        correctedAt: { type: Date, default: null },
        correctedByUserId: { type: "ObjectId", ref: "User", default: null },
        correctionReason: { type: String, default: null, maxlength: 500 },
        correctionCount: { type: Number, required: true, default: 0, min: 0 },
        ...versionField,
        ...actorFields
      },
      baseSchemaOptions
    );
    attendanceRecordSchema.index(
      { sessionId: 1, studentUserId: 1 },
      { unique: true, name: "uniq_session_student" }
    );
    attendanceRecordSchema.index(
      { studentUserId: 1, courseOfferingId: 1, status: 1 },
      { name: "student_offering_status" }
    );
    attendanceRecordSchema.index({ studentUserId: 1, termId: 1 }, { name: "student_term" });
    attendanceRecordSchema.index({ courseOfferingId: 1, studentUserId: 1 }, { name: "offering_student" });
    AttendanceRecordModel = model(
      "AttendanceRecord",
      attendanceRecordSchema,
      COLLECTIONS.attendanceRecords
    );
  }
});

// src/modules/attendance/attendance-session.model.ts
var attendance_session_model_exports = {};
__export(attendance_session_model_exports, {
  AttendanceSessionModel: () => AttendanceSessionModel
});
var countsSchema, attendanceSessionSchema, AttendanceSessionModel;
var init_attendance_session_model = __esm({
  "src/modules/attendance/attendance-session.model.ts"() {
    init_dist();
    init_schema_conventions();
    countsSchema = new Schema(
      {
        total: { type: Number, required: true, default: 0, min: 0 },
        present: { type: Number, required: true, default: 0, min: 0 },
        absent: { type: Number, required: true, default: 0, min: 0 },
        late: { type: Number, required: true, default: 0, min: 0 },
        excused: { type: Number, required: true, default: 0, min: 0 },
        unmarked: { type: Number, required: true, default: 0, min: 0 }
      },
      { _id: false, versionKey: false }
    );
    attendanceSessionSchema = new Schema(
      {
        courseOfferingId: { type: "ObjectId", ref: "CourseOffering", required: true },
        sectionId: { type: "ObjectId", ref: "Section", required: true },
        termId: { type: "ObjectId", ref: "AcademicTerm", required: true },
        programmeId: { type: "ObjectId", ref: "Programme", required: true },
        facultyUserId: { type: "ObjectId", ref: "User", required: true },
        markedByUserId: { type: "ObjectId", ref: "User", default: null },
        date: { type: Date, required: true },
        slot: { type: String, required: true, trim: true, maxlength: 20 },
        startTime: {
          type: String,
          default: null,
          match: /^([01]\d|2[0-3]):[0-5]\d$/
        },
        endTime: {
          type: String,
          default: null,
          match: /^([01]\d|2[0-3]):[0-5]\d$/
        },
        topic: { type: String, default: null, maxlength: 200 },
        status: {
          type: String,
          required: true,
          enum: SESSION_STATUSES,
          default: "held"
        },
        submissionState: {
          type: String,
          required: true,
          enum: SESSION_SUBMISSION_STATES,
          default: "draft"
        },
        counts: {
          type: countsSchema,
          required: true,
          default: () => ({ total: 0, present: 0, absent: 0, late: 0, excused: 0, unmarked: 0 })
        },
        submittedAt: { type: Date, default: null },
        cancelledAt: { type: Date, default: null },
        cancelledByUserId: { type: "ObjectId", ref: "User", default: null },
        cancellationReason: { type: String, default: null, maxlength: 500 },
        lockedAt: { type: Date, default: null },
        lockedByUserId: { type: "ObjectId", ref: "User", default: null },
        ...versionField,
        ...actorFields
      },
      baseSchemaOptions
    );
    attendanceSessionSchema.index(
      { courseOfferingId: 1, date: 1, slot: 1 },
      { unique: true, name: "uniq_offering_date_slot" }
    );
    attendanceSessionSchema.index({ sectionId: 1, date: -1 }, { name: "section_date" });
    attendanceSessionSchema.index({ facultyUserId: 1, date: -1 }, { name: "faculty_date" });
    attendanceSessionSchema.index({ termId: 1, submissionState: 1 }, { name: "term_submission" });
    attendanceSessionSchema.index({ courseOfferingId: 1, date: -1 }, { name: "offering_date" });
    attendanceSessionSchema.index({ status: 1, date: -1 }, { name: "status_date" });
    attendanceSessionSchema.index({ date: -1 }, { name: "date_desc" });
    AttendanceSessionModel = model(
      "AttendanceSession",
      attendanceSessionSchema,
      COLLECTIONS.attendanceSessions
    );
  }
});

// src/modules/attendance/attendance.serialiser.ts
function count(value) {
  return typeof value === "number" && Number.isFinite(value) ? value : 0;
}
function text(value) {
  return typeof value === "string" && value.length > 0 ? value : null;
}
function toAttendanceCounts(value) {
  return {
    total: count(value?.total),
    present: count(value?.present),
    absent: count(value?.absent),
    late: count(value?.late),
    excused: count(value?.excused),
    unmarked: count(value?.unmarked)
  };
}
function toAttendanceSessionDto(session, context) {
  const offeringId = context.offering.id.length > 0 ? context.offering.id : toId(session.courseOfferingId);
  return {
    id: toId(session._id),
    offering: {
      id: offeringId,
      courseCode: context.offering.courseCode,
      courseTitle: context.offering.courseTitle,
      sectionName: context.offering.sectionName,
      termName: context.offering.termName
    },
    date: toCalendarDate(session.date) ?? "1970-01-01",
    slot: session.slot,
    startTime: text(session.startTime),
    endTime: text(session.endTime),
    status: session.status,
    submissionState: session.submissionState,
    topic: text(session.topic),
    counts: toAttendanceCounts(session.counts),
    markedBy: toUserRef(context.markedBy),
    submittedAt: toIso(session.submittedAt ?? null),
    cancelledAt: toIso(session.cancelledAt ?? null),
    cancelledBy: toUserRef(context.cancelledBy),
    cancellationReason: text(session.cancellationReason),
    isLocked: context.isLocked,
    canEdit: context.canEdit,
    version: count(session.version),
    createdAt: toIso(session.createdAt ?? null) ?? (/* @__PURE__ */ new Date(0)).toISOString(),
    updatedAt: toIso(session.updatedAt ?? null) ?? (/* @__PURE__ */ new Date(0)).toISOString()
  };
}
function countsAsAttended(status, policy) {
  const tally = { ...EMPTY_TALLY, [status]: 1 };
  return applyPolicy(tally, policy).attended === 1;
}
function toAttendanceRecordDto(record, context) {
  const status = record.status;
  return {
    id: toId(record._id),
    sessionId: toId(record.sessionId),
    student: {
      id: context.student.id,
      enrollmentNumber: context.student.enrollmentNumber,
      fullName: context.student.fullName
    },
    status,
    countsAsAttended: countsAsAttended(status, context.policy),
    markedAt: toIso(record.markedAt) ?? (/* @__PURE__ */ new Date(0)).toISOString(),
    markedBy: toUserRef(context.markedBy),
    correctedAt: toIso(record.correctedAt ?? null),
    correctedBy: toUserRef(context.correctedBy),
    correctionReason: text(record.correctionReason),
    version: count(record.version)
  };
}
function toSessionRosterEntry(entry) {
  const record = entry.record ?? null;
  return {
    enrolmentId: toId(entry.enrolmentId),
    studentUserId: toId(entry.studentUserId),
    enrollmentNumber: entry.enrollmentNumber,
    fullName: entry.fullName,
    photoUrl: text(entry.photoUrl),
    rollNumber: text(entry.rollNumber),
    status: record?.status ? record.status : null,
    recordId: record ? toId(record._id) : null,
    version: record ? count(record.version) : null
  };
}
function toAttendanceSessionDetail(session, roster, policy) {
  return { session, roster: [...roster], policy };
}
function toAttendanceHistoryEntry(source) {
  const record = source.record ?? null;
  const sessionId = toId(source.sessionId);
  return {
    id: record ? toId(record._id) : sessionId,
    sessionId,
    date: toCalendarDate(source.date) ?? "1970-01-01",
    slot: source.slot,
    startTime: text(source.startTime),
    sessionStatus: source.sessionStatus,
    topic: text(source.topic),
    offering: {
      id: source.offering.id,
      courseCode: source.offering.courseCode,
      courseTitle: source.offering.courseTitle
    },
    status: record?.status ? record.status : null,
    corrected: record?.correctedAt != null,
    correctionReason: text(record?.correctionReason),
    markedAt: toIso(record?.markedAt ?? null)
  };
}
var init_attendance_serialiser = __esm({
  "src/modules/attendance/attendance.serialiser.ts"() {
    init_dist2();
    init_serialisation();
  }
});
function num(value) {
  return typeof value === "number" && Number.isFinite(value) ? value : 0;
}
function str(value) {
  return typeof value === "string" ? value : "";
}
function strArray(value) {
  return Array.isArray(value) ? value.filter((entry) => typeof entry === "string") : [];
}
function oid(value) {
  if (!value || !Types.ObjectId.isValid(value)) return null;
  return new Types.ObjectId(value);
}
function objectIds(values) {
  return values.map((value) => oid(value)).filter((value) => value !== null);
}
function tallyFromBuckets(buckets) {
  const counts = { ...EMPTY_TALLY };
  for (const bucket of buckets ?? []) {
    if (bucket.status === "present" || bucket.status === "absent" || bucket.status === "late" || bucket.status === "excused") {
      counts[statusToTallyKey(bucket.status)] += num(bucket.count);
    }
  }
  return counts;
}
function zeroTally() {
  return { ...EMPTY_TALLY };
}
function utcMidnight(calendarDate) {
  return /* @__PURE__ */ new Date(`${calendarDate}T00:00:00.000Z`);
}
function offeringLabelStages(localField) {
  return [
    {
      $lookup: {
        from: COLLECTIONS.courseOfferings,
        localField,
        foreignField: "_id",
        as: "__offering"
      }
    },
    { $unwind: { path: "$__offering", preserveNullAndEmptyArrays: true } },
    {
      $lookup: {
        from: COLLECTIONS.courses,
        localField: "__offering.courseId",
        foreignField: "_id",
        as: "__course"
      }
    },
    {
      $lookup: {
        from: COLLECTIONS.sections,
        localField: "__offering.sectionId",
        foreignField: "_id",
        as: "__section"
      }
    },
    {
      $lookup: {
        from: COLLECTIONS.academicTerms,
        localField: "__offering.termId",
        foreignField: "_id",
        as: "__term"
      }
    }
  ];
}
function offeringLabelProjection() {
  return {
    offeringCourseCode: { $arrayElemAt: ["$__course.code", 0] },
    offeringCourseTitle: { $arrayElemAt: ["$__course.title", 0] },
    offeringSectionName: { $arrayElemAt: ["$__section.name", 0] },
    offeringTermName: { $arrayElemAt: ["$__term.name", 0] }
  };
}
function aggregateRows(deps, collection, pipeline) {
  const capable = deps.mongo.connection.collection(collection);
  return capable.aggregate(pipeline).toArray();
}
function findOneRow(deps, collection, filter) {
  const capable = deps.mongo.connection.collection(collection);
  return capable.findOne(filter);
}
function distinctValues(deps, collection, field, filter) {
  const capable = deps.mongo.connection.collection(collection);
  return capable.distinct(field, filter);
}
function offeringMetaPipeline(offeringIds) {
  return [
    { $match: { _id: { $in: objectIds(offeringIds) } } },
    { $lookup: { from: COLLECTIONS.courses, localField: "courseId", foreignField: "_id", as: "course" } },
    { $lookup: { from: COLLECTIONS.sections, localField: "sectionId", foreignField: "_id", as: "section" } },
    { $lookup: { from: COLLECTIONS.academicTerms, localField: "termId", foreignField: "_id", as: "term" } },
    {
      $lookup: {
        from: COLLECTIONS.facultyAssignments,
        let: { offeringId: "$_id" },
        pipeline: [
          { $match: { $expr: { $eq: ["$courseOfferingId", "$$offeringId"] }, isActive: true } },
          { $sort: { assignedAt: 1 } },
          {
            $lookup: {
              from: COLLECTIONS.users,
              localField: "facultyUserId",
              foreignField: "_id",
              as: "faculty"
            }
          },
          { $project: { _id: 0, name: { $arrayElemAt: ["$faculty.name", 0] } } }
        ],
        as: "activeFaculty"
      }
    },
    {
      $project: {
        programmeId: 1,
        attendancePolicyOverrideId: 1,
        credits: 1,
        courseCode: { $arrayElemAt: ["$course.code", 0] },
        courseTitle: { $arrayElemAt: ["$course.title", 0] },
        courseCredits: { $arrayElemAt: ["$course.credits", 0] },
        sectionName: { $arrayElemAt: ["$section.name", 0] },
        termName: { $arrayElemAt: ["$term.name", 0] },
        instructors: "$activeFaculty.name"
      }
    }
  ];
}
async function loadOfferingLabels(deps, offeringIds) {
  const ids = [...new Set(offeringIds.filter((value) => oid(value) !== null))];
  const result = /* @__PURE__ */ new Map();
  if (ids.length === 0) return result;
  const rows = await aggregateRows(
    deps,
    COLLECTIONS.courseOfferings,
    offeringMetaPipeline(ids)
  );
  for (const row of rows) {
    const id = toId(row._id);
    result.set(id, {
      id,
      courseCode: str(row.courseCode),
      courseTitle: str(row.courseTitle),
      sectionName: str(row.sectionName),
      termName: str(row.termName)
    });
  }
  return result;
}
function createAttendanceSummaryService(deps) {
  const summaryTtl = deps.env.CACHE_ATTENDANCE_SUMMARY_TTL_SECONDS;
  function aggregate(collection, pipeline) {
    return aggregateRows(deps, collection, pipeline);
  }
  function findOne(collection, filter) {
    return findOneRow(deps, collection, filter);
  }
  function distinct(collection, field, filter) {
    return distinctValues(deps, collection, field, filter);
  }
  function tallyRows(scope) {
    const match = {};
    const student = oid(scope.studentUserId);
    if (student) match.studentUserId = student;
    else if (scope.studentUserIds && scope.studentUserIds.length > 0) {
      match.studentUserId = { $in: objectIds(scope.studentUserIds) };
    }
    const offering = oid(scope.courseOfferingId);
    if (offering) match.courseOfferingId = offering;
    else if (scope.offeringIds && scope.offeringIds.length > 0) {
      match.courseOfferingId = { $in: objectIds(scope.offeringIds) };
    }
    const term = oid(scope.termId);
    if (term) match.termId = term;
    return aggregate(COLLECTIONS.attendanceRecords, [
      { $match: match },
      {
        $lookup: {
          from: COLLECTIONS.attendanceSessions,
          let: { sessionId: "$sessionId" },
          pipeline: [
            {
              $match: {
                $expr: { $eq: ["$_id", "$$sessionId"] },
                submissionState: "submitted",
                status: "held"
              }
            },
            { $project: { _id: 1 } }
          ],
          as: "session"
        }
      },
      { $unwind: "$session" },
      {
        $group: {
          _id: { offering: "$courseOfferingId", student: "$studentUserId", status: "$status" },
          count: { $sum: 1 }
        }
      },
      {
        $group: {
          _id: { offering: "$_id.offering", student: "$_id.student" },
          buckets: { $push: { status: "$_id.status", count: "$count" } }
        }
      }
    ]);
  }
  async function cancelledRows(scope) {
    const match = { status: "cancelled" };
    const offering = oid(scope.courseOfferingId);
    if (offering) match.courseOfferingId = offering;
    else if (scope.offeringIds) {
      if (scope.offeringIds.length === 0) return /* @__PURE__ */ new Map();
      match.courseOfferingId = { $in: objectIds(scope.offeringIds) };
    }
    const term = oid(scope.termId);
    if (term) match.termId = term;
    const rows = await aggregate(COLLECTIONS.attendanceSessions, [
      { $match: match },
      { $group: { _id: "$courseOfferingId", cancelled: { $sum: 1 } } }
    ]);
    return new Map(rows.map((row) => [toId(row._id), num(row.cancelled)]));
  }
  async function sessionCountRows(offeringIds) {
    if (offeringIds.length === 0) return /* @__PURE__ */ new Map();
    const rows = await aggregate(COLLECTIONS.attendanceSessions, [
      { $match: { courseOfferingId: { $in: objectIds(offeringIds) } } },
      {
        $group: {
          _id: { offering: "$courseOfferingId", submissionState: "$submissionState", status: "$status" },
          count: { $sum: 1 }
        }
      }
    ]);
    const result = /* @__PURE__ */ new Map();
    for (const row of rows) {
      const id = toId(row._id.offering);
      const entry = result.get(id) ?? { held: 0, cancelled: 0, draft: 0 };
      if (row._id.status === "cancelled") entry.cancelled += num(row.count);
      else if (row._id.submissionState === "submitted") entry.held += num(row.count);
      else entry.draft += num(row.count);
      result.set(id, entry);
    }
    return result;
  }
  function offeringMetaRows(offeringIds) {
    if (offeringIds.length === 0) return Promise.resolve([]);
    return aggregate(COLLECTIONS.courseOfferings, offeringMetaPipeline(offeringIds));
  }
  async function rosterRows(input) {
    const result = /* @__PURE__ */ new Map();
    if (input.offeringIds.length === 0) return result;
    const match = {
      courseOfferingId: { $in: objectIds(input.offeringIds) },
      status: "active"
    };
    if (input.studentUserIds && input.studentUserIds.length > 0) {
      match.studentUserId = { $in: objectIds(input.studentUserIds) };
    }
    const rows = await aggregate(COLLECTIONS.enrolments, [
      { $match: match },
      {
        $lookup: {
          from: COLLECTIONS.studentProfiles,
          localField: "studentUserId",
          foreignField: "userId",
          as: "profiles"
        }
      },
      {
        $project: {
          courseOfferingId: 1,
          studentUserId: 1,
          enrollmentNumber: { $arrayElemAt: ["$profiles.enrollmentNumber", 0] },
          fullName: { $arrayElemAt: ["$profiles.fullName", 0] },
          photoUrl: { $arrayElemAt: ["$profiles.photoUrl", 0] },
          rollNumber: { $arrayElemAt: ["$profiles.rollNumber", 0] }
        }
      },
      { $sort: { enrollmentNumber: 1 } }
    ]);
    for (const row of rows) {
      const offeringId = toId(row.courseOfferingId);
      const list = result.get(offeringId) ?? [];
      list.push({
        studentUserId: row.studentUserId,
        enrollmentNumber: str(row.enrollmentNumber),
        fullName: str(row.fullName),
        photoUrl: row.photoUrl ?? null,
        rollNumber: row.rollNumber ?? null
      });
      result.set(offeringId, list);
    }
    return result;
  }
  async function studentIdentity(studentUserId) {
    const id = oid(studentUserId);
    if (!id) return { id: studentUserId, enrollmentNumber: "", fullName: "" };
    const profile = await findOne(COLLECTIONS.studentProfiles, { userId: id });
    if (profile) {
      return {
        id: studentUserId,
        enrollmentNumber: str(profile.enrollmentNumber),
        fullName: str(profile.fullName)
      };
    }
    const user = await findOne(COLLECTIONS.users, { _id: id });
    return { id: studentUserId, enrollmentNumber: "", fullName: str(user?.name) };
  }
  async function termRef(termId) {
    const id = oid(termId);
    if (!id) return null;
    const row = await findOne(COLLECTIONS.academicTerms, { _id: id });
    if (!row) return null;
    return { id: toId(row._id), code: str(row.code), name: str(row.name) };
  }
  async function resolvePolicies(metas) {
    const institution = await deps.settings.resolveAttendancePolicy({});
    const programmePolicies = /* @__PURE__ */ new Map();
    for (const meta of metas) {
      if (meta.attendancePolicyOverrideId) continue;
      const programmeId = toId(meta.programmeId);
      if (!programmeId || programmePolicies.has(programmeId)) continue;
      const resolved = await deps.settings.resolveAttendancePolicy({ programmeId });
      programmePolicies.set(programmeId, resolved);
    }
    const result = /* @__PURE__ */ new Map();
    for (const meta of metas) {
      const offeringId = toId(meta._id);
      let policy = institution.policy;
      let source = institution.source;
      if (meta.attendancePolicyOverrideId) {
        const resolved = await deps.settings.resolveAttendancePolicy({
          courseOfferingId: offeringId,
          programmeId: toId(meta.programmeId) || null
        });
        policy = resolved.policy;
        source = resolved.source;
      } else {
        const programmeId = toId(meta.programmeId);
        const programme = programmeId ? programmePolicies.get(programmeId) : void 0;
        if (programme && programme.policyId !== institution.policyId) {
          policy = programme.policy;
          source = programme.source;
        }
      }
      result.set(offeringId, { policy, source });
    }
    return { policies: result, institution };
  }
  function buildSubject(meta, tally, policy) {
    const outcome = summariseAttendance(tally, policy);
    return {
      offering: {
        id: toId(meta._id),
        courseCode: str(meta.courseCode),
        courseTitle: str(meta.courseTitle),
        credits: num(meta.credits ?? meta.courseCredits),
        sectionName: str(meta.sectionName),
        termName: str(meta.termName),
        instructors: strArray(meta.instructors)
      },
      counts: {
        conducted: outcome.conducted,
        present: num(tally.present),
        absent: num(tally.absent),
        late: num(tally.late),
        excused: num(tally.excused),
        cancelled: num(tally.cancelled),
        missed: outcome.missed,
        attended: outcome.attended
      },
      percentage: outcome.percentage,
      requiredPercentage: outcome.requiredPercentage,
      standing: outcome.standing,
      recovery: outcome.recovery
    };
  }
  function distributionOf(tally) {
    const total = num(tally.present) + num(tally.absent) + num(tally.late) + num(tally.excused);
    return ["present", "absent", "late", "excused"].map((status) => {
      const value = num(tally[status]);
      return { status, count: value, percentage: computePercentage(value, total, 1) ?? 0 };
    });
  }
  async function loadStudentSummary(input) {
    const id = oid(input.studentUserId);
    const enrolledOfferingIds = id ? (await distinct(COLLECTIONS.enrolments, "courseOfferingId", {
      studentUserId: id,
      status: "active",
      ...oid(input.termId) ? { termId: oid(input.termId) } : {},
      ...oid(input.courseOfferingId) ? { courseOfferingId: oid(input.courseOfferingId) } : {}
    })).map((value) => toId(value)) : [];
    const [rows, identity, term] = await Promise.all([
      tallyRows({
        studentUserId: input.studentUserId,
        courseOfferingId: input.courseOfferingId,
        termId: input.termId
      }),
      studentIdentity(input.studentUserId),
      termRef(input.termId)
    ]);
    const tallyByOffering = /* @__PURE__ */ new Map();
    for (const row of rows) {
      tallyByOffering.set(toId(row._id.offering), tallyFromBuckets(row.buckets));
    }
    const offeringIds = [.../* @__PURE__ */ new Set([...enrolledOfferingIds, ...tallyByOffering.keys()])].filter(
      (value) => value.length > 0
    );
    const [cancelled, metas] = await Promise.all([
      cancelledRows({ courseOfferingId: input.courseOfferingId, offeringIds, termId: input.termId }),
      offeringMetaRows(offeringIds)
    ]);
    const { policies, institution } = await resolvePolicies(metas);
    const subjects = [];
    const tallies = [];
    for (const meta of metas) {
      const offeringId = toId(meta._id);
      const policy = policies.get(offeringId)?.policy;
      if (!policy) continue;
      const base = tallyByOffering.get(offeringId) ?? zeroTally();
      const tally = { ...base, cancelled: cancelled.get(offeringId) ?? 0 };
      tallies.push(tally);
      subjects.push(buildSubject(meta, tally, policy));
    }
    subjects.sort((a, b) => a.offering.courseCode.localeCompare(b.offering.courseCode));
    const shortfallSubjects = subjects.filter((subject) => subject.standing === "short").sort(
      (a, b) => (a.percentage ?? 0) - (b.percentage ?? 0) || a.offering.courseCode.localeCompare(b.offering.courseCode)
    );
    const overallTally = addTallies(...tallies);
    const overall = subjects.length === 0 || tallies.length === 0 ? null : (() => {
      const outcome = summariseAttendance(overallTally, institution.policy);
      return {
        conducted: outcome.conducted,
        present: num(overallTally.present),
        absent: num(overallTally.absent),
        late: num(overallTally.late),
        excused: num(overallTally.excused),
        cancelled: num(overallTally.cancelled),
        missed: outcome.missed,
        attended: outcome.attended,
        percentage: outcome.percentage,
        requiredPercentage: outcome.requiredPercentage,
        standing: outcome.standing,
        recovery: outcome.recovery
      };
    })();
    return {
      student: identity,
      term,
      overall,
      subjects,
      shortfallSubjects,
      policy: institution.policy,
      generatedAt: (/* @__PURE__ */ new Date()).toISOString(),
      cached: false
    };
  }
  async function loadOfferings(offeringIds, studentUserIds) {
    const requested = [...new Set(offeringIds.filter((value) => oid(value) !== null))];
    if (requested.length === 0) return [];
    const [metas, roster, rows, cancelled, sessionCounts] = await Promise.all([
      offeringMetaRows(requested),
      rosterRows({ offeringIds: requested, studentUserIds }),
      tallyRows({ offeringIds: requested, studentUserIds }),
      cancelledRows({ offeringIds: requested }),
      sessionCountRows(requested)
    ]);
    const { policies } = await resolvePolicies(metas);
    const tallyByKey = /* @__PURE__ */ new Map();
    for (const row of rows) {
      tallyByKey.set(`${toId(row._id.offering)}::${toId(row._id.student)}`, tallyFromBuckets(row.buckets));
    }
    const studentsByOffering = /* @__PURE__ */ new Map();
    const pushStudent = (offeringId, student) => {
      const list = studentsByOffering.get(offeringId) ?? [];
      list.push(student);
      studentsByOffering.set(offeringId, list);
    };
    for (const meta of metas) {
      const offeringId = toId(meta._id);
      const policy = policies.get(offeringId)?.policy;
      if (!policy) continue;
      const rosterEntries = roster.get(offeringId) ?? [];
      const seen = /* @__PURE__ */ new Set();
      for (const entry of rosterEntries) {
        const studentUserId = toId(entry.studentUserId);
        seen.add(studentUserId);
        const tally = tallyByKey.get(`${offeringId}::${studentUserId}`) ?? zeroTally();
        pushStudent(offeringId, {
          studentUserId,
          enrollmentNumber: str(entry.enrollmentNumber),
          fullName: str(entry.fullName),
          tally,
          outcome: summariseAttendance(tally, policy)
        });
      }
      if (studentUserIds.length > 0) {
        for (const studentUserId of studentUserIds) {
          if (seen.has(studentUserId)) continue;
          const tally = tallyByKey.get(`${offeringId}::${studentUserId}`) ?? zeroTally();
          pushStudent(offeringId, {
            studentUserId,
            enrollmentNumber: "",
            fullName: "",
            tally,
            outcome: summariseAttendance(tally, policy)
          });
        }
      }
    }
    const batches = [];
    for (const meta of metas) {
      const offeringId = toId(meta._id);
      const policyEntry = policies.get(offeringId);
      if (!policyEntry) continue;
      const students = (studentsByOffering.get(offeringId) ?? []).sort(
        (a, b) => a.enrollmentNumber.localeCompare(b.enrollmentNumber)
      );
      const totals = addTallies(...students.map((row) => row.tally));
      batches.push({
        courseOfferingId: offeringId,
        offering: {
          id: offeringId,
          courseCode: str(meta.courseCode),
          courseTitle: str(meta.courseTitle),
          credits: num(meta.credits ?? meta.courseCredits),
          sectionName: str(meta.sectionName),
          termName: str(meta.termName),
          instructors: strArray(meta.instructors)
        },
        policy: policyEntry.policy,
        policySource: policyEntry.source,
        sessions: sessionCounts.get(offeringId) ?? { held: 0, cancelled: 0, draft: 0 },
        distribution: distributionOf(totals),
        totals,
        students
      });
    }
    return batches;
  }
  async function loadHistory(input) {
    const page = Math.max(1, input.page ?? 1);
    const pageSize = Math.min(200, Math.max(1, input.pageSize ?? 25));
    const includeCancelled = input.includeCancelled ?? true;
    const sessionFilter = includeCancelled ? { $or: [{ submissionState: "submitted" }, { status: "cancelled" }] } : { submissionState: "submitted", status: "held" };
    const enrolledOfferingIds = await distinct(COLLECTIONS.enrolments, "courseOfferingId", {
      studentUserId: oid(input.studentUserId),
      status: "active",
      ...input.termId ? { termId: oid(input.termId) } : {}
    });
    const scopeIds = enrolledOfferingIds.map((value) => oid(toId(value))).filter((value) => value !== null);
    const offering = oid(input.courseOfferingId);
    if (offering) {
      sessionFilter.courseOfferingId = scopeIds.some((id) => id.equals(offering)) ? offering : { $in: [] };
    } else {
      sessionFilter.courseOfferingId = { $in: scopeIds };
    }
    const term = oid(input.termId);
    if (term) sessionFilter.termId = term;
    if (input.from || input.to) {
      sessionFilter.date = {
        ...input.from ? { $gte: utcMidnight(input.from) } : {},
        ...input.to ? { $lte: utcMidnight(input.to) } : {}
      };
    }
    if (input.status) {
      const sessionIds2 = await distinct(COLLECTIONS.attendanceRecords, "sessionId", {
        studentUserId: oid(input.studentUserId),
        status: input.status
      });
      sessionFilter._id = { $in: sessionIds2.map((value) => oid(toId(value))).filter((value) => value !== null) };
    }
    const sortDir = input.sortDir === "asc" ? 1 : -1;
    const [facets] = await aggregate(COLLECTIONS.attendanceSessions, [
      { $match: sessionFilter },
      { $sort: { date: sortDir, slot: sortDir, _id: sortDir } },
      {
        $facet: {
          rows: [
            { $skip: (page - 1) * pageSize },
            { $limit: pageSize },
            ...offeringLabelStages("courseOfferingId"),
            { $project: { date: 1, slot: 1, startTime: 1, status: 1, topic: 1, courseOfferingId: 1, ...offeringLabelProjection() } }
          ],
          total: [{ $count: "value" }]
        }
      }
    ]);
    const rows = facets?.rows ?? [];
    const total = num(facets?.total?.[0]?.value);
    const sessionIds = rows.map((row) => toId(row._id));
    const recordBySession = /* @__PURE__ */ new Map();
    if (sessionIds.length > 0) {
      const records = await aggregate(COLLECTIONS.attendanceRecords, [
        {
          $match: {
            sessionId: { $in: sessionIds.map((value) => oid(value)).filter((value) => value !== null) },
            studentUserId: oid(input.studentUserId)
          }
        },
        { $project: { sessionId: 1, status: 1, markedAt: 1, correctedAt: 1, correctionReason: 1 } }
      ]);
      for (const record of records) {
        recordBySession.set(toId(record.sessionId), record);
      }
    }
    return {
      total,
      page,
      pageSize,
      rows: rows.map(
        (row) => toAttendanceHistoryEntry({
          sessionId: row._id,
          date: row.date,
          slot: str(row.slot),
          startTime: typeof row.startTime === "string" ? row.startTime : null,
          sessionStatus: row.status === "cancelled" ? "cancelled" : "held",
          topic: typeof row.topic === "string" ? row.topic : null,
          offering: {
            id: toId(row.courseOfferingId),
            courseCode: str(row.offeringCourseCode),
            courseTitle: str(row.offeringCourseTitle)
          },
          record: recordBySession.get(toId(row._id)) ?? null
        })
      )
    };
  }
  async function summariseStudent(input) {
    const key = {
      group: CACHE_GROUPS.attendance,
      domain: attendanceDomains.summaryForStudent(input.studentUserId),
      parts: [input.termId ?? "all"]
    };
    const result = await deps.cache.getOrLoad(key, {
      ttlSeconds: summaryTtl,
      load: () => loadStudentSummary(input)
    });
    return { ...result.value, cached: result.source === "cache" };
  }
  async function countStudentsBelowThreshold(input) {
    const offeringFilter = { status: { $ne: "archived" } };
    const term = oid(input.termId ?? null);
    if (term) offeringFilter["termId"] = term;
    const programme = oid(input.programmeId ?? null);
    if (programme) offeringFilter["programmeId"] = programme;
    const section = oid(input.sectionId ?? null);
    if (section) offeringFilter["sectionId"] = section;
    const explicitOffering = oid(input.courseOfferingId ?? null);
    if (explicitOffering) offeringFilter["_id"] = explicitOffering;
    const offeringIds = explicitOffering ? [String(input.courseOfferingId)] : (await aggregate(COLLECTIONS.courseOfferings, [
      { $match: offeringFilter },
      { $project: { _id: 1 } }
    ])).map((row) => toId(row._id));
    if (offeringIds.length === 0) return 0;
    const [rows, metas] = await Promise.all([
      tallyRows({ offeringIds }),
      offeringMetaRows(offeringIds)
    ]);
    const { policies } = await resolvePolicies(metas);
    const perStudent = /* @__PURE__ */ new Map();
    for (const row of rows) {
      const studentId = toId(row._id.student);
      const offeringId = toId(row._id.offering);
      const byOffering = perStudent.get(studentId) ?? /* @__PURE__ */ new Map();
      byOffering.set(offeringId, tallyFromBuckets(row.buckets));
      perStudent.set(studentId, byOffering);
    }
    let below = 0;
    for (const byOffering of perStudent.values()) {
      for (const [offeringId, tally] of byOffering) {
        const policy = policies.get(offeringId)?.policy;
        if (!policy) continue;
        if (summariseAttendance(tally, policy).standing === "short") {
          below += 1;
          break;
        }
      }
    }
    return below;
  }
  async function institutionAttendance(input) {
    const sessionMatch = { status: "held", submissionState: "submitted" };
    const term = oid(input.termId ?? null);
    if (term) sessionMatch["termId"] = term;
    const sessionLookup = {
      $lookup: {
        from: COLLECTIONS.attendanceSessions,
        localField: "sessionId",
        foreignField: "_id",
        as: "session",
        pipeline: [{ $match: sessionMatch }, { $project: { _id: 1 } }]
      }
    };
    const [statusRows, subjectRows, belowThreshold] = await Promise.all([
      aggregate(COLLECTIONS.attendanceRecords, [
        sessionLookup,
        { $unwind: "$session" },
        { $group: { _id: "$status", count: { $sum: 1 } } }
      ]),
      aggregate(COLLECTIONS.attendanceRecords, [
        sessionLookup,
        { $unwind: "$session" },
        { $group: { _id: "$courseOfferingId", buckets: { $push: { status: "$status", count: 1 } } } }
      ]),
      countStudentsBelowThreshold({ termId: input.termId ?? void 0 })
    ]);
    const tally = { ...zeroTally() };
    for (const row of statusRows) {
      const key = row._id;
      if (key in tally) tally[key] = row.count;
    }
    const { policy } = await deps.settings.resolveAttendancePolicy({});
    const outcome = summariseAttendance(tally, policy);
    let subjectsBelowThreshold = 0;
    for (const row of subjectRows) {
      const subjectOutcome = summariseAttendance(tallyFromBuckets(row.buckets), policy);
      if (subjectOutcome.percentage !== null && subjectOutcome.percentage < policy.minimumAttendancePercentage) {
        subjectsBelowThreshold += 1;
      }
    }
    return {
      conducted: outcome.conducted,
      attended: outcome.attended,
      percentage: outcome.percentage,
      studentsBelowThreshold: belowThreshold,
      subjectsBelowThreshold
    };
  }
  return {
    summariseStudent,
    institutionAttendance,
    async summariseManyOfferings(offeringIds, studentUserIds) {
      return loadOfferings(offeringIds, studentUserIds ?? []);
    },
    async summariseOffering(input) {
      const [batch] = await loadOfferings(
        [input.courseOfferingId],
        input.studentUserIds ? [...input.studentUserIds] : []
      );
      if (!batch) {
        throw notFound("Course offering", input.courseOfferingId);
      }
      const students = [...batch.students].sort((a, b) => {
        const left = a.outcome.percentage ?? Number.POSITIVE_INFINITY;
        const right = b.outcome.percentage ?? Number.POSITIVE_INFINITY;
        return left - right || a.enrollmentNumber.localeCompare(b.enrollmentNumber);
      });
      const totals = summariseAttendance(batch.totals, batch.policy);
      const belowThreshold = students.filter((row) => row.outcome.standing === "short").length;
      return {
        offering: {
          id: batch.offering.id,
          courseCode: batch.offering.courseCode,
          courseTitle: batch.offering.courseTitle,
          sectionName: batch.offering.sectionName,
          termName: batch.offering.termName,
          credits: batch.offering.credits,
          instructors: [...batch.offering.instructors]
        },
        policy: batch.policy,
        totals: {
          sessionsHeld: batch.sessions.held,
          sessionsCancelled: batch.sessions.cancelled,
          sessionsDraft: batch.sessions.draft,
          conducted: totals.conducted,
          present: num(batch.totals.present),
          absent: num(batch.totals.absent),
          late: num(batch.totals.late),
          excused: num(batch.totals.excused),
          studentsEnrolled: batch.students.length,
          classPercentage: totals.percentage
        },
        distribution: batch.distribution.map((entry) => ({ ...entry })),
        students: students.map((row) => ({
          studentUserId: row.studentUserId,
          enrollmentNumber: row.enrollmentNumber,
          fullName: row.fullName,
          conducted: row.outcome.conducted,
          attended: row.outcome.attended,
          present: num(row.tally.present),
          absent: num(row.tally.absent),
          late: num(row.tally.late),
          excused: num(row.tally.excused),
          percentage: row.outcome.percentage,
          requiredPercentage: row.outcome.requiredPercentage,
          standing: row.outcome.standing,
          classesNeededToRecover: row.outcome.recovery.classesNeededToRecover
        })),
        belowThreshold,
        generatedAt: (/* @__PURE__ */ new Date()).toISOString()
      };
    },
    countStudentsBelowThreshold,
    async historyForStudent(input) {
      const key = {
        group: CACHE_GROUPS.attendance,
        domain: attendanceDomains.historyForStudent(input.studentUserId),
        parts: [
          input.courseOfferingId ?? "all",
          input.termId ?? "all",
          input.from ?? "",
          input.to ?? "",
          input.status ?? "all",
          input.includeCancelled === false ? "held" : "with-cancelled",
          input.sortDir === "asc" ? "asc" : "desc",
          input.page ?? 1,
          input.pageSize ?? 25
        ]
      };
      const result = await deps.cache.getOrLoad(key, {
        ttlSeconds: summaryTtl,
        load: () => loadHistory(input)
      });
      return { ...result.value, cached: result.source === "cache" };
    },
    async subjectDetail(input) {
      const [meta] = await offeringMetaRows([input.offeringId]);
      if (!meta) throw notFound("Course offering", input.offeringId);
      const resolved = await deps.settings.resolveAttendancePolicy({
        courseOfferingId: input.offeringId,
        programmeId: toId(meta.programmeId) || null
      });
      const summary = await summariseStudent({
        studentUserId: input.studentUserId,
        courseOfferingId: input.offeringId
      });
      let subject = summary.subjects.find((entry) => entry.offering.id === input.offeringId);
      if (!subject) {
        const cancelledCounts = await cancelledRows({ courseOfferingId: input.offeringId });
        const tally = {
          ...zeroTally(),
          cancelled: cancelledCounts.get(input.offeringId) ?? 0
        };
        subject = buildSubject(meta, tally, resolved.policy);
      }
      const history = await this.historyForStudent({
        studentUserId: input.studentUserId,
        courseOfferingId: input.offeringId,
        page: 1,
        pageSize: input.recentLimit ?? 10,
        includeCancelled: true
      });
      return { summary: subject, policy: resolved.policy, recentSessions: history.rows };
    }
  };
}
var init_attendance_summary_service = __esm({
  "src/modules/attendance/attendance-summary.service.ts"() {
    init_dist2();
    init_dist();
    init_domains();
    init_schema_conventions();
    init_app_error();
    init_serialisation();
    init_attendance_serialiser();
  }
});

// src/modules/timetable/class-occurrence.model.ts
var class_occurrence_model_exports = {};
__export(class_occurrence_model_exports, {
  ClassOccurrenceModel: () => ClassOccurrenceModel
});
var classOccurrenceSchema, ClassOccurrenceModel;
var init_class_occurrence_model = __esm({
  "src/modules/timetable/class-occurrence.model.ts"() {
    init_schema_conventions();
    classOccurrenceSchema = new Schema(
      {
        timetableEntryId: { type: "ObjectId", ref: "TimetableEntry", default: null },
        courseOfferingId: { type: "ObjectId", ref: "CourseOffering", required: true },
        courseId: { type: "ObjectId", ref: "Course", required: true },
        sectionId: { type: "ObjectId", ref: "Section", required: true },
        programmeId: { type: "ObjectId", ref: "Programme", required: true },
        termId: { type: "ObjectId", ref: "AcademicTerm", required: true },
        facultyUserId: { type: "ObjectId", ref: "User", required: true },
        scheduledDate: { type: Date, required: true },
        scheduledStartTime: { type: String, required: true, match: /^([01]\d|2[0-3]):[0-5]\d$/ },
        scheduledEndTime: { type: String, required: true, match: /^([01]\d|2[0-3]):[0-5]\d$/ },
        period: { type: String, required: true, trim: true, maxlength: 12 },
        room: { type: String, default: null, trim: true, maxlength: 60 },
        state: {
          type: String,
          required: true,
          enum: ["scheduled", "cancelled", "rescheduled"],
          default: "scheduled"
        },
        cancelledAt: { type: Date, default: null },
        cancelledBy: { type: "ObjectId", ref: "User", default: null },
        cancellationReason: { type: String, default: null, trim: true, maxlength: 500 },
        rescheduledToId: { type: "ObjectId", ref: "ClassOccurrence", default: null },
        rescheduledFromId: { type: "ObjectId", ref: "ClassOccurrence", default: null },
        attendanceSessionId: { type: "ObjectId", ref: "AttendanceSession", default: null },
        ...actorFields
      },
      { ...baseSchemaOptions, collection: COLLECTIONS.classOccurrences }
    );
    classOccurrenceSchema.index(
      { courseOfferingId: 1, scheduledDate: 1, period: 1 },
      { unique: true, name: "uniq_offering_date_period" }
    );
    classOccurrenceSchema.index({ facultyUserId: 1, scheduledDate: 1 }, { name: "faculty_date" });
    classOccurrenceSchema.index({ scheduledDate: 1, state: 1 }, { name: "date_state" });
    classOccurrenceSchema.index({ termId: 1, scheduledDate: 1 }, { name: "term_date" });
    classOccurrenceSchema.index({ timetableEntryId: 1, scheduledDate: 1 }, { name: "entry_date" });
    classOccurrenceSchema.index({ sectionId: 1, scheduledDate: 1 }, { name: "section_date" });
    classOccurrenceSchema.index({ attendanceSessionId: 1 }, { name: "session" });
    ClassOccurrenceModel = model(
      "ClassOccurrence",
      classOccurrenceSchema
    );
  }
});
function isSafeAppLink(link) {
  if (typeof link !== "string" || link.length === 0 || link.length > 512) return false;
  if (!link.startsWith("/")) return false;
  if (link.startsWith("//") || link.startsWith("/\\")) return false;
  if (link.includes("\\")) return false;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(link)) return false;
  for (const character of link) {
    const code = character.codePointAt(0) ?? 0;
    if (code < 32 || code === 127) return false;
  }
  return true;
}
var notificationSchema, NotificationModel;
var init_notification_model = __esm({
  "src/modules/notifications/notification.model.ts"() {
    init_dist();
    init_schema_conventions();
    notificationSchema = new Schema(
      {
        userId: { type: "ObjectId", ref: "User", required: true },
        type: {
          type: String,
          required: true,
          enum: NOTIFICATION_TYPES
        },
        priority: {
          type: String,
          required: true,
          enum: NOTIFICATION_PRIORITIES,
          default: "normal"
        },
        title: { type: String, required: true, trim: true, maxlength: 180 },
        body: { type: String, required: true, trim: true, maxlength: 2e3 },
        link: { type: String, default: null, maxlength: 512 },
        read: { type: Boolean, required: true, default: false },
        readAt: { type: Date, default: null },
        refType: { type: String, default: null, maxlength: 64 },
        refId: { type: "ObjectId", default: null },
        occurrenceId: { type: "ObjectId", ref: "ClassOccurrence", default: null },
        attendanceSessionId: { type: "ObjectId", ref: "AttendanceSession", default: null },
        reminderStage: { type: String, default: null, enum: [...REMINDER_STAGES, null] },
        resolvedAt: { type: Date, default: null },
        dedupeKey: { type: String, default: null, maxlength: 200 },
        expiresAt: { type: Date, required: true }
      },
      baseSchemaOptions
    );
    notificationSchema.index({ userId: 1, read: 1, createdAt: -1 }, { name: "user_read_created" });
    notificationSchema.index({ userId: 1, createdAt: -1 }, { name: "user_created" });
    notificationSchema.index(
      { userId: 1, dedupeKey: 1 },
      {
        unique: true,
        partialFilterExpression: { dedupeKey: { $type: "string" } },
        name: "uniq_user_dedupe"
      }
    );
    notificationSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0, name: "ttl_expires_at" });
    notificationSchema.index(
      { userId: 1, resolvedAt: 1, createdAt: -1 },
      { name: "user_resolved_created" }
    );
    notificationSchema.index(
      { occurrenceId: 1, reminderStage: 1 },
      { name: "occurrence_stage", partialFilterExpression: { occurrenceId: { $type: "objectId" } } }
    );
    NotificationModel = model(
      "Notification",
      notificationSchema,
      COLLECTIONS.notifications
    );
  }
});
var timetableEntrySchema, TimetableEntryModel, calendarEntrySchema, CalendarEntryModel;
var init_timetable_model = __esm({
  "src/modules/timetable/timetable.model.ts"() {
    init_schema_conventions();
    timetableEntrySchema = new Schema(
      {
        courseOfferingId: { type: "ObjectId", ref: "CourseOffering", required: true },
        courseId: { type: "ObjectId", ref: "Course", required: true },
        sectionId: { type: "ObjectId", ref: "Section", required: true },
        programmeId: { type: "ObjectId", ref: "Programme", required: true },
        termId: { type: "ObjectId", ref: "AcademicTerm", required: true },
        facultyUserId: { type: "ObjectId", ref: "User", required: true },
        dayOfWeek: { type: Number, required: true, min: 0, max: 6 },
        startTime: { type: String, required: true, match: /^([01]\d|2[0-3]):[0-5]\d$/ },
        endTime: { type: String, required: true, match: /^([01]\d|2[0-3]):[0-5]\d$/ },
        period: { type: String, required: true, trim: true, maxlength: 12 },
        effectiveFrom: { type: Date, required: true },
        effectiveTo: { type: Date, required: true },
        room: { type: String, default: null, trim: true, maxlength: 60 },
        ...actorFields,
        ...archiveFields
      },
      { ...baseSchemaOptions, collection: COLLECTIONS.timetableEntries }
    );
    timetableEntrySchema.index(
      { sectionId: 1, termId: 1, dayOfWeek: 1, period: 1 },
      { unique: true, name: "uniq_section_slot", partialFilterExpression: { status: "active" } }
    );
    timetableEntrySchema.index({ facultyUserId: 1, dayOfWeek: 1, termId: 1 }, { name: "faculty_day" });
    timetableEntrySchema.index({ termId: 1, dayOfWeek: 1, status: 1 }, { name: "term_day_status" });
    timetableEntrySchema.index({ courseOfferingId: 1, dayOfWeek: 1 }, { name: "offering_day" });
    timetableEntrySchema.index({ sectionId: 1, status: 1 }, { name: "section_status" });
    TimetableEntryModel = model(
      "TimetableEntry",
      timetableEntrySchema
    );
    calendarEntrySchema = new Schema(
      {
        date: { type: Date, required: true },
        name: { type: String, required: true, trim: true, maxlength: 160 },
        kind: {
          type: String,
          required: true,
          enum: ["holiday", "non_working", "exam", "event"],
          default: "holiday"
        },
        scope: {
          type: String,
          required: true,
          enum: ["institution", "department", "programme"],
          default: "institution"
        },
        scopeRefId: { type: "ObjectId", default: null },
        suspendsClasses: { type: Boolean, required: true, default: true },
        academicTermId: { type: "ObjectId", ref: "AcademicTerm", default: null },
        note: { type: String, default: null, trim: true, maxlength: 500 },
        ...actorFields
      },
      { ...baseSchemaOptions, collection: COLLECTIONS.calendarEntries }
    );
    calendarEntrySchema.index({ date: 1, scope: 1 }, { name: "date_scope" });
    calendarEntrySchema.index({ date: 1, suspendsClasses: 1 }, { name: "date_suspends" });
    calendarEntrySchema.index(
      { date: 1, scope: 1, scopeRefId: 1 },
      { unique: true, name: "uniq_calendar_day" }
    );
    CalendarEntryModel = model(
      "CalendarEntry",
      calendarEntrySchema
    );
  }
});
async function generateOccurrencesForWindow(window) {
  const { from, to, utcOffsetMinutes, logger: logger2 } = window;
  if (from > to) return { created: 0, scanned: 0 };
  const rules = await TimetableEntryModel.find(
    {
      status: "active",
      effectiveFrom: { $lte: to },
      effectiveTo: { $gte: from }
    },
    {
      courseOfferingId: 1,
      courseId: 1,
      sectionId: 1,
      programmeId: 1,
      termId: 1,
      facultyUserId: 1,
      dayOfWeek: 1,
      startTime: 1,
      endTime: 1,
      period: 1,
      room: 1,
      effectiveFrom: 1,
      effectiveTo: 1
    }
  ).lean();
  if (rules.length === 0) return { created: 0, scanned: 0 };
  const holidays = await CalendarEntryModel.find(
    { suspendsClasses: true, date: { $gte: from, $lte: to } },
    { date: 1, scope: 1, scopeRefId: 1 }
  ).lean();
  const institutionHolidays = /* @__PURE__ */ new Set();
  const programmeHolidays = /* @__PURE__ */ new Set();
  const departmentHolidays = /* @__PURE__ */ new Set();
  for (const holiday of holidays) {
    const key = holiday.date.toISOString().slice(0, 10);
    if (holiday.scope === "institution") institutionHolidays.add(key);
    else if (holiday.scope === "programme") programmeHolidays.add(`${key}:${toId(holiday.scopeRefId)}`);
    else departmentHolidays.add(`${key}:${toId(holiday.scopeRefId)}`);
  }
  const documents = [];
  let scanned = 0;
  const now = /* @__PURE__ */ new Date();
  for (const rule of rules) {
    let cursor = rule.effectiveFrom > from ? startOfDayUtc(rule.effectiveFrom) : from;
    const last = rule.effectiveTo < to ? startOfDayUtc(rule.effectiveTo) : to;
    while (cursor <= last) {
      scanned += 1;
      const key = cursor.toISOString().slice(0, 10);
      const weekday = new Date(cursor.getTime() + utcOffsetMinutes * 6e4).getUTCDay();
      const suspended = institutionHolidays.has(key) || programmeHolidays.has(`${key}:${toId(rule.programmeId)}`) || departmentHolidays.has(`${key}:${toId(rule.sectionId)}`);
      if (weekday === rule.dayOfWeek && !suspended) {
        documents.push({
          timetableEntryId: new Types.ObjectId(toId(rule["_id"])),
          courseOfferingId: rule.courseOfferingId,
          courseId: rule.courseId,
          sectionId: rule.sectionId,
          programmeId: rule.programmeId,
          termId: rule.termId,
          facultyUserId: rule.facultyUserId,
          scheduledDate: cursor,
          scheduledStartTime: rule.startTime,
          scheduledEndTime: rule.endTime,
          period: rule.period,
          room: rule.room ?? null,
          state: "scheduled",
          attendanceSessionId: null,
          createdAt: now,
          updatedAt: now
        });
      }
      cursor = new Date(cursor.getTime() + 864e5);
    }
  }
  if (documents.length === 0) return { created: 0, scanned };
  try {
    const result = await ClassOccurrenceModel.insertMany(documents, { ordered: false });
    return { created: result.length, scanned };
  } catch (error) {
    const writeErrors = error.writeErrors ?? [];
    const inserted = error.insertedDocs ?? [];
    if (error.code !== 11e3 && writeErrors.length === 0) throw error;
    logger2?.debug(
      { attempted: documents.length, duplicates: writeErrors.length, created: inserted.length },
      "occurrence generation skipped rows that already existed"
    );
    return { created: inserted.length, scanned };
  }
}
function startOfDayUtc(value) {
  return /* @__PURE__ */ new Date(`${value.toISOString().slice(0, 10)}T00:00:00.000Z`);
}
var init_occurrence_generator = __esm({
  "src/modules/timetable/occurrence-generator.ts"() {
    init_class_occurrence_model();
    init_timetable_model();
    init_serialisation();
  }
});

// src/modules/timetable/timetable.service.ts
var timetable_service_exports = {};
__export(timetable_service_exports, {
  createTimetableService: () => createTimetableService
});
function createTimetableService(deps) {
  function oid2(value) {
    return toIdOrNull(value);
  }
  function dateKey(date) {
    return date.toISOString().slice(0, 10);
  }
  function dateOf(value) {
    return /* @__PURE__ */ new Date(`${value}T00:00:00.000Z`);
  }
  function addDays(date, days) {
    return new Date(date.getTime() + days * 864e5);
  }
  async function offsetMinutes() {
    try {
      const settings = await deps.settings.get();
      const timezone = settings.institution.timezone;
      const known = {
        "Asia/Kolkata": 330,
        "Asia/Calcutta": 330,
        UTC: 0,
        "Etc/UTC": 0
      };
      return known[timezone] ?? DEFAULT_UTC_OFFSET_MINUTES;
    } catch {
      return DEFAULT_UTC_OFFSET_MINUTES;
    }
  }
  async function decorate(rows) {
    if (rows.length === 0) return [];
    const db = deps.mongo.connection.db;
    if (!db) throw new Error("Mongo connection is not ready");
    const offeringIds = [...new Set(rows.map((row) => toId(row.courseOfferingId)))].map(
      (value) => new Types.ObjectId(value)
    );
    const offerings = await db.collection("course_offerings").find({ _id: { $in: offeringIds } }).project({ courseId: 1, sectionId: 1 }).toArray();
    const courseIds = [...new Set(offerings.map((row) => toId(row["courseId"])))].map(
      (value) => new Types.ObjectId(value)
    );
    const sectionIds = [...new Set(offerings.map((row) => toId(row["sectionId"])))].map(
      (value) => new Types.ObjectId(value)
    );
    const facultyIds = [...new Set(rows.map((row) => toId(row.facultyUserId)))].map(
      (value) => new Types.ObjectId(value)
    );
    const [courses, sections, faculty] = await Promise.all([
      db.collection("courses").find({ _id: { $in: courseIds } }).project({ code: 1, title: 1 }).toArray(),
      db.collection("sections").find({ _id: { $in: sectionIds } }).project({ name: 1, code: 1 }).toArray(),
      db.collection("users").find({ _id: { $in: facultyIds } }).project({ name: 1 }).toArray()
    ]);
    const courseById = new Map(courses.map((row) => [toId(row["_id"]), row]));
    const sectionById = new Map(sections.map((row) => [toId(row["_id"]), row]));
    const facultyById = new Map(faculty.map((row) => [toId(row["_id"]), row]));
    const offeringById = new Map(offerings.map((row) => [toId(row["_id"]), row]));
    const counts = await ClassOccurrenceModel.aggregate([
      {
        $match: {
          timetableEntryId: {
            $in: rows.map((row) => new Types.ObjectId(toId(row["_id"])))
          },
          state: "scheduled",
          scheduledDate: { $gte: new Date((/* @__PURE__ */ new Date()).toISOString().slice(0, 10)) }
        }
      },
      { $group: { _id: "$timetableEntryId", count: { $sum: 1 } } }
    ]);
    const countById = new Map(counts.map((row) => [toId(row["_id"]), row.count]));
    return rows.map((row) => {
      const offering = offeringById.get(toId(row.courseOfferingId));
      const course = offering ? courseById.get(toId(offering["courseId"])) : void 0;
      const section = offering ? sectionById.get(toId(offering["sectionId"])) : void 0;
      const person = facultyById.get(toId(row.facultyUserId));
      return {
        id: toId(row["_id"]),
        courseOfferingId: toId(row.courseOfferingId),
        courseCode: String(course?.["code"] ?? ""),
        courseTitle: String(course?.["title"] ?? ""),
        sectionId: toId(row.sectionId),
        sectionName: String(section?.["name"] ?? section?.["code"] ?? ""),
        facultyUserId: toId(row.facultyUserId),
        facultyName: String(person?.["name"] ?? ""),
        dayOfWeek: row.dayOfWeek,
        startTime: row.startTime,
        endTime: row.endTime,
        period: row.period,
        room: row.room ?? null,
        effectiveFrom: dateKey(row.effectiveFrom),
        effectiveTo: dateKey(row.effectiveTo),
        status: row.status,
        occurrenceCount: countById.get(toId(row["_id"])) ?? 0
      };
    });
  }
  async function assertNoConflict(candidate, message) {
    const existing = await TimetableEntryModel.find(
      {
        status: "active",
        termId: candidate.termId,
        dayOfWeek: candidate.dayOfWeek,
        ...candidate.excludeId ? { _id: { $ne: candidate.excludeId } } : {},
        $or: [
          { facultyUserId: candidate.facultyUserId },
          { sectionId: candidate.sectionId }
        ],
        effectiveFrom: { $lte: candidate.effectiveTo },
        effectiveTo: { $gte: candidate.effectiveFrom }
      },
      { facultyUserId: 1, sectionId: 1, startTime: 1, endTime: 1, period: 1 }
    ).lean();
    for (const row of existing) {
      const overlaps = candidate.startTime < row.endTime && row.startTime < candidate.endTime;
      if (!overlaps) continue;
      const sameFaculty = toId(row.facultyUserId) === toId(candidate.facultyUserId);
      throw conflict(
        message(
          sameFaculty ? `the instructor is already teaching ${row.period} (${row.startTime}\u2013${row.endTime}) on that day` : `the section already has ${row.period} (${row.startTime}\u2013${row.endTime}) on that day`
        )
      );
    }
  }
  async function generateOccurrences(horizonDays) {
    const offset = await offsetMinutes();
    const today = dateOf(new Date(Date.now() + offset * 6e4).toISOString().slice(0, 10));
    return generateOccurrencesForWindow({
      from: today,
      to: addDays(today, horizonDays),
      utcOffsetMinutes: offset,
      logger: deps.logger
    });
  }
  return {
    async list(query) {
      const filter = { status: "active" };
      const termId = oid2(query.termId);
      if (termId) filter["termId"] = termId;
      const sectionId = oid2(query.sectionId);
      if (sectionId) filter["sectionId"] = sectionId;
      const facultyUserId = oid2(query.facultyUserId);
      if (facultyUserId) filter["facultyUserId"] = facultyUserId;
      const rows = await TimetableEntryModel.find(filter).sort({ dayOfWeek: 1, startTime: 1 }).lean();
      return decorate(rows);
    },
    async create(input, actorUserId) {
      if (input.startTime >= input.endTime) {
        throw validationError("A class must end after it starts", [
          { path: "endTime", code: "custom", message: "The end time must be later than the start time" }
        ]);
      }
      if (input.effectiveFrom > input.effectiveTo) {
        throw validationError("The effective range is inverted", [
          { path: "effectiveTo", code: "custom", message: "The end date must not precede the start date" }
        ]);
      }
      const offering = await deps.mongo.connection.db?.collection("course_offerings").findOne({ _id: new Types.ObjectId(input.courseOfferingId) });
      if (!offering) throw notFound("Course offering", input.courseOfferingId);
      let facultyUserId = oid2(input.facultyUserId);
      if (!facultyUserId) {
        const assignment = await deps.mongo.connection.db?.collection("faculty_assignments").findOne(
          { courseOfferingId: offering["_id"], role: "primary", status: "active" },
          { projection: { facultyUserId: 1 } }
        );
        facultyUserId = oid2(assignment ? toId(assignment["facultyUserId"]) : null);
      }
      if (!facultyUserId) {
        throw academicRuleViolation(
          "Assign an instructor to this offering before adding it to the timetable"
        );
      }
      const candidate = {
        courseOfferingId: new Types.ObjectId(input.courseOfferingId),
        courseId: new Types.ObjectId(toId(offering["courseId"])),
        sectionId: new Types.ObjectId(toId(offering["sectionId"])),
        programmeId: new Types.ObjectId(toId(offering["programmeId"])),
        termId: new Types.ObjectId(toId(offering["termId"])),
        facultyUserId,
        dayOfWeek: input.dayOfWeek,
        startTime: input.startTime,
        endTime: input.endTime,
        period: input.period,
        effectiveFrom: dateOf(input.effectiveFrom),
        effectiveTo: dateOf(input.effectiveTo),
        room: input.room ?? null,
        status: "active",
        createdBy: new Types.ObjectId(actorUserId),
        updatedBy: new Types.ObjectId(actorUserId)
      };
      await assertNoConflict(
        { ...candidate, excludeId: null },
        (detail) => `This slot clashes: ${detail}`
      );
      const created = await TimetableEntryModel.create(candidate);
      await generateOccurrences(28);
      const [view] = await decorate([created.toObject()]);
      return view;
    },
    async update(id, input, actorUserId) {
      const existing = await TimetableEntryModel.findById(id);
      if (!existing) throw notFound("Timetable entry", id);
      const next = {
        dayOfWeek: input.dayOfWeek ?? existing.dayOfWeek,
        startTime: input.startTime ?? existing.startTime,
        endTime: input.endTime ?? existing.endTime,
        period: input.period ?? existing.period,
        effectiveFrom: input.effectiveFrom ? dateOf(input.effectiveFrom) : existing.effectiveFrom,
        effectiveTo: input.effectiveTo ? dateOf(input.effectiveTo) : existing.effectiveTo,
        room: input.room === void 0 ? existing.room : input.room,
        facultyUserId: oid2(input.facultyUserId) ?? existing.facultyUserId
      };
      if (next.startTime >= next.endTime) {
        throw validationError("A class must end after it starts", [
          { path: "endTime", code: "custom", message: "The end time must be later than the start time" }
        ]);
      }
      await assertNoConflict(
        {
          facultyUserId: next.facultyUserId,
          sectionId: existing.sectionId,
          termId: existing.termId,
          dayOfWeek: next.dayOfWeek,
          startTime: next.startTime,
          endTime: next.endTime,
          effectiveFrom: next.effectiveFrom,
          effectiveTo: next.effectiveTo,
          excludeId: existing._id
        },
        (detail) => `This change clashes: ${detail}`
      );
      const today = dateOf((/* @__PURE__ */ new Date()).toISOString().slice(0, 10));
      await ClassOccurrenceModel.deleteMany({
        timetableEntryId: existing._id,
        state: "scheduled",
        attendanceSessionId: null,
        scheduledDate: { $gte: today }
      });
      Object.assign(existing, next, { updatedBy: new Types.ObjectId(actorUserId) });
      await existing.save();
      await generateOccurrences(28);
      const [view] = await decorate([existing.toObject()]);
      return view;
    },
    async archive(id, reason, actorUserId) {
      const existing = await TimetableEntryModel.findById(id);
      if (!existing) throw notFound("Timetable entry", id);
      const today = dateOf((/* @__PURE__ */ new Date()).toISOString().slice(0, 10));
      await ClassOccurrenceModel.deleteMany({
        timetableEntryId: existing._id,
        state: "scheduled",
        attendanceSessionId: null,
        scheduledDate: { $gte: today }
      });
      existing.status = "archived";
      existing.archivedAt = /* @__PURE__ */ new Date();
      existing.archivedBy = new Types.ObjectId(actorUserId);
      existing.archiveReason = reason;
      existing.updatedBy = new Types.ObjectId(actorUserId);
      await existing.save();
    },
    async cancelOccurrence(id, reason, actorUserId) {
      const occurrence = await ClassOccurrenceModel.findById(id);
      if (!occurrence) throw notFound("Class occurrence", id);
      if (occurrence.state === "cancelled") {
        throw academicRuleViolation("This class has already been cancelled");
      }
      if (occurrence.attendanceSessionId) {
        throw academicRuleViolation(
          "Attendance has already been recorded for this class; it cannot be cancelled"
        );
      }
      occurrence.state = "cancelled";
      occurrence.cancelledAt = /* @__PURE__ */ new Date();
      occurrence.cancelledBy = new Types.ObjectId(actorUserId);
      occurrence.cancellationReason = reason;
      await occurrence.save();
      return (await this.occurrencesForFaculty(toId(occurrence.facultyUserId), {
        from: dateKey(occurrence.scheduledDate),
        to: dateKey(occurrence.scheduledDate)
      })).find((row) => row.id === id);
    },
    async rescheduleOccurrence(id, input, actorUserId) {
      const original = await ClassOccurrenceModel.findById(id);
      if (!original) throw notFound("Class occurrence", id);
      if (original.state !== "scheduled") {
        throw academicRuleViolation("Only a class that is still scheduled can be moved");
      }
      if (original.attendanceSessionId) {
        throw academicRuleViolation("Attendance has already been recorded for this class");
      }
      const replacement = await ClassOccurrenceModel.create({
        timetableEntryId: original.timetableEntryId,
        courseOfferingId: original.courseOfferingId,
        courseId: original.courseId,
        sectionId: original.sectionId,
        programmeId: original.programmeId,
        termId: original.termId,
        facultyUserId: original.facultyUserId,
        scheduledDate: dateOf(input.date),
        scheduledStartTime: input.startTime,
        scheduledEndTime: input.endTime,
        period: input.period,
        room: original.room,
        state: "scheduled",
        rescheduledFromId: original._id,
        attendanceSessionId: null,
        createdBy: new Types.ObjectId(actorUserId)
      });
      original.state = "rescheduled";
      original.rescheduledToId = replacement._id;
      original.cancellationReason = input.reason;
      await original.save();
      const views = await this.occurrencesForFaculty(toId(original.facultyUserId), {
        from: dateKey(original.scheduledDate) < input.date ? dateKey(original.scheduledDate) : input.date,
        to: dateKey(original.scheduledDate) > input.date ? dateKey(original.scheduledDate) : input.date
      });
      const byId = new Map(views.map((row) => [row.id, row]));
      return {
        original: byId.get(id),
        replacement: byId.get(toId(replacement._id))
      };
    },
    generateOccurrences,
    async occurrencesForFaculty(facultyUserId, range) {
      return occurrencesInRange(facultyUserId, range);
    },
    async occurrencesForStudent(studentUserId, range) {
      const db = deps.mongo.connection.db;
      if (!db) throw new Error("Mongo connection is not ready");
      const enrolments = await db.collection("enrolments").find({ studentUserId: new Types.ObjectId(studentUserId), status: "active" }).project({ courseOfferingId: 1 }).toArray();
      const offeringIds = enrolments.map((row) => row["courseOfferingId"]);
      if (offeringIds.length === 0) return [];
      return occurrencesInRange(null, { ...range, offeringIds });
    },
    async listCalendar(range) {
      const rows = await CalendarEntryModel.find({
        date: { $gte: dateOf(range.from), $lte: dateOf(range.to) }
      }).sort({ date: 1 }).lean();
      return rows.map((row) => ({
        id: toId(row["_id"]),
        date: dateKey(row.date),
        name: row.name,
        kind: row.kind,
        scope: row.scope,
        scopeRefId: toIdOrNull(row.scopeRefId),
        suspendsClasses: row.suspendsClasses,
        note: row.note ?? null
      }));
    },
    async upsertCalendar(input, actorUserId) {
      const scopeRefId = oid2(input.scopeRefId);
      if (input.scope !== "institution" && !scopeRefId) {
        throw validationError("Choose the department or programme this applies to", [
          { path: "scopeRefId", code: "custom", message: "A scoped calendar day needs a target" }
        ]);
      }
      const result = await CalendarEntryModel.findOneAndUpdate(
        { date: dateOf(input.date), scope: input.scope, scopeRefId: scopeRefId ?? null },
        {
          $set: {
            name: input.name,
            kind: input.kind,
            suspendsClasses: input.suspendsClasses,
            note: input.note ?? null,
            updatedBy: new Types.ObjectId(actorUserId)
          },
          $setOnInsert: {
            createdBy: new Types.ObjectId(actorUserId)
          }
        },
        { upsert: true, returnDocument: "after" }
      );
      if (!result) throw new Error("Calendar upsert returned no document");
      if (input.suspendsClasses) {
        await ClassOccurrenceModel.deleteMany({
          scheduledDate: dateOf(input.date),
          state: "scheduled",
          attendanceSessionId: null
        });
      }
      return {
        id: toId(result._id),
        date: dateKey(result.date),
        name: result.name,
        kind: result.kind,
        scope: result.scope,
        scopeRefId: toIdOrNull(result.scopeRefId),
        suspendsClasses: result.suspendsClasses,
        note: result.note ?? null
      };
    },
    async deleteCalendar(id) {
      const result = await CalendarEntryModel.deleteOne({ _id: new Types.ObjectId(id) });
      if (result.deletedCount === 0) throw notFound("Calendar entry", id);
    }
  };
  async function occurrencesInRange(facultyUserId, range) {
    const db = deps.mongo.connection.db;
    if (!db) throw new Error("Mongo connection is not ready");
    const filter = {
      scheduledDate: { $gte: dateOf(range.from), $lte: dateOf(range.to) }
    };
    if (facultyUserId) filter["facultyUserId"] = new Types.ObjectId(facultyUserId);
    if (range.offeringIds) filter["courseOfferingId"] = { $in: range.offeringIds };
    const offeringId = oid2(range.courseOfferingId);
    if (offeringId) filter["courseOfferingId"] = offeringId;
    const sectionId = oid2(range.sectionId);
    if (sectionId) filter["sectionId"] = sectionId;
    const rows = await ClassOccurrenceModel.find(filter).sort({ scheduledDate: 1, scheduledStartTime: 1 }).lean();
    if (rows.length === 0) return [];
    const settings = await deps.settings.get();
    const policy = settings.reminders;
    const offset = await offsetMinutes();
    const now = /* @__PURE__ */ new Date();
    const courseIds = [...new Set(rows.map((row) => toId(row.courseId)))].map((v) => new Types.ObjectId(v));
    const sectionIds = [...new Set(rows.map((row) => toId(row.sectionId)))].map((v) => new Types.ObjectId(v));
    const facultyIds = [...new Set(rows.map((row) => toId(row.facultyUserId)))].map((v) => new Types.ObjectId(v));
    const sessionIds = rows.map((row) => row.attendanceSessionId ? new Types.ObjectId(toId(row.attendanceSessionId)) : null).filter((value) => value !== null);
    const [courses, sections, faculty, sessions] = await Promise.all([
      db.collection("courses").find({ _id: { $in: courseIds } }).project({ code: 1, title: 1 }).toArray(),
      db.collection("sections").find({ _id: { $in: sectionIds } }).project({ name: 1, code: 1 }).toArray(),
      db.collection("users").find({ _id: { $in: facultyIds } }).project({ name: 1 }).toArray(),
      sessionIds.length > 0 ? db.collection("attendance_sessions").find({ _id: { $in: sessionIds } }).project({ submissionState: 1 }).toArray() : Promise.resolve([])
    ]);
    const courseById = new Map(courses.map((row) => [toId(row["_id"]), row]));
    const sectionById = new Map(sections.map((row) => [toId(row["_id"]), row]));
    const facultyById = new Map(faculty.map((row) => [toId(row["_id"]), row]));
    const sessionById = new Map(sessions.map((row) => [toId(row["_id"]), row["submissionState"]]));
    return rows.map((row) => {
      const course = courseById.get(toId(row.courseId));
      const section = sectionById.get(toId(row.sectionId));
      const person = facultyById.get(toId(row.facultyUserId));
      const sessionState = row.attendanceSessionId ? sessionById.get(toId(row.attendanceSessionId)) ?? "none" : "none";
      const monitoring = deriveMonitoringStatus({
        occurrenceState: row.state,
        date: dateKey(row.scheduledDate),
        startTime: row.scheduledStartTime,
        endTime: row.scheduledEndTime,
        sessionState,
        graceMinutes: policy.graceMinutes,
        now,
        utcOffsetMinutes: offset
      });
      return {
        id: toId(row["_id"]),
        courseOfferingId: toId(row.courseOfferingId),
        courseCode: String(course?.["code"] ?? ""),
        courseTitle: String(course?.["title"] ?? ""),
        sectionId: toId(row.sectionId),
        sectionName: String(section?.["name"] ?? section?.["code"] ?? ""),
        facultyUserId: toId(row.facultyUserId),
        facultyName: String(person?.["name"] ?? ""),
        date: dateKey(row.scheduledDate),
        startTime: row.scheduledStartTime,
        endTime: row.scheduledEndTime,
        period: row.period,
        room: row.room ?? null,
        state: row.state,
        cancellationReason: row.cancellationReason ?? null,
        attendanceSessionId: toIdOrNull(row.attendanceSessionId),
        submissionState: sessionState,
        monitoringStatus: monitoring,
        canMark: monitoring !== "cancelled" && monitoring !== "rescheduled"
      };
    });
  }
}
var DEFAULT_UTC_OFFSET_MINUTES;
var init_timetable_service = __esm({
  "src/modules/timetable/timetable.service.ts"() {
    init_dist2();
    init_occurrence_generator();
    init_app_error();
    init_serialisation();
    init_class_occurrence_model();
    init_timetable_model();
    DEFAULT_UTC_OFFSET_MINUTES = 330;
  }
});

// src/modules/monitoring/monitoring.service.ts
var monitoring_service_exports = {};
__export(monitoring_service_exports, {
  createMonitoringService: () => createMonitoringService
});
function createMonitoringService(deps) {
  function dateKey(date) {
    return date.toISOString().slice(0, 10);
  }
  function dateOf(value) {
    return /* @__PURE__ */ new Date(`${value}T00:00:00.000Z`);
  }
  function addDays(date, days) {
    return new Date(date.getTime() + days * 864e5);
  }
  async function offsetMinutes() {
    try {
      const settings = await deps.settings.get();
      const known = {
        "Asia/Kolkata": 330,
        "Asia/Calcutta": 330,
        UTC: 0,
        "Etc/UTC": 0
      };
      return known[settings.institution.timezone] ?? DEFAULT_UTC_OFFSET_MINUTES2;
    } catch {
      return DEFAULT_UTC_OFFSET_MINUTES2;
    }
  }
  async function localToday() {
    const offset = await offsetMinutes();
    return dateOf(new Date(Date.now() + offset * 6e4).toISOString().slice(0, 10));
  }
  async function policyOf() {
    try {
      const settings = await deps.settings.get();
      return {
        graceMinutes: settings.reminders.graceMinutes,
        firstReminderMinutes: settings.reminders.firstReminderMinutes,
        secondReminderMinutes: settings.reminders.secondReminderMinutes,
        dailySummaryTime: settings.reminders.dailySummaryTime,
        enabled: settings.reminders.enabled,
        horizonDays: settings.reminders.occurrenceHorizonDays
      };
    } catch {
      return {
        graceMinutes: DEFAULT_GRACE_MINUTES,
        firstReminderMinutes: DEFAULT_REMINDER_POLICY.firstReminderMinutes,
        secondReminderMinutes: DEFAULT_REMINDER_POLICY.secondReminderMinutes,
        dailySummaryTime: DEFAULT_REMINDER_POLICY.dailySummaryTime,
        enabled: true,
        horizonDays: 28
      };
    }
  }
  function actionFor(occurrence) {
    if (occurrence.date !== occurrence.today) {
      return { href: null, label: null };
    }
    if (occurrence.sessionId) {
      return {
        href: `/faculty/attendance?session=${occurrence.sessionId}`,
        label: "Continue draft"
      };
    }
    const params = new URLSearchParams({
      offering: occurrence.offeringId,
      date: occurrence.date,
      slot: occurrence.period
    });
    return { href: `/faculty/attendance?${params.toString()}`, label: "Mark attendance" };
  }
  async function candidates(lookbackDays) {
    const today = await localToday();
    const from = addDays(today, -0);
    const occurrences = await ClassOccurrenceModel.find({
      scheduledDate: { $gte: from, $lte: today },
      state: "scheduled"
    }).lean();
    if (occurrences.length === 0) return [];
    const sessionIds = occurrences.map((row) => toIdOrNull(row.attendanceSessionId)).filter((value) => value !== null).map((value) => new Types.ObjectId(value));
    const db = deps.mongo.connection.db;
    if (!db) throw new Error("Mongo connection is not ready");
    const sessions = sessionIds.length > 0 ? await db.collection("attendance_sessions").find({ _id: { $in: sessionIds } }).project({ submissionState: 1 }).toArray() : [];
    const stateById = new Map(sessions.map((row) => [toId(row["_id"]), row["submissionState"]]));
    return occurrences.map((row) => ({
      occurrence: row,
      sessionState: row.attendanceSessionId ? stateById.get(toId(row.attendanceSessionId)) ?? "none" : "none"
    }));
  }
  function reminderKey(userId, occurrenceId, stage) {
    return `attendance:${userId}:${occurrenceId}:${stage}`;
  }
  async function insertNotification(document) {
    try {
      await NotificationModel.create(document);
      return true;
    } catch (error) {
      if (error.code === 11e3) return false;
      throw error;
    }
  }
  return {
    async run() {
      const started = Date.now();
      const policy = await policyOf();
      if (!policy.enabled) {
        return {
          scanned: 0,
          remindersSent: 0,
          digestsSent: 0,
          resolved: 0,
          occurrencesGenerated: 0,
          durationMs: Date.now() - started
        };
      }
      const now = /* @__PURE__ */ new Date();
      const offset = await offsetMinutes();
      const nowLocal = await localToday();
      const today = nowLocal;
      const { generateOccurrences } = await Promise.resolve().then(() => (init_timetable_service(), timetable_service_exports)).then(
        (module) => ({ generateOccurrences: createTimetableGenerator(deps) })
      );
      const generated = await generateOccurrences(policy.horizonDays);
      const staleBefore = await localToday();
      const staleOccurrences = await ClassOccurrenceModel.find(
        { scheduledDate: { $lt: staleBefore } },
        { _id: 1 }
      ).limit(5e3).lean();
      let resolved = 0;
      if (staleOccurrences.length > 0) {
        const settled = await NotificationModel.updateMany(
          {
            occurrenceId: { $in: staleOccurrences.map((row) => new Types.ObjectId(toId(row._id))) },
            resolvedAt: null
          },
          { $set: { resolvedAt: now, read: true, readAt: now } }
        );
        resolved += settled.modifiedCount ?? 0;
      }
      const rows = await candidates();
      const db = deps.mongo.connection.db;
      if (!db) throw new Error("Mongo connection is not ready");
      const courseIds = [...new Set(rows.map((row) => toId(row.occurrence.courseId)))];
      const sectionIds = [...new Set(rows.map((row) => toId(row.occurrence.sectionId)))];
      const courses = await db.collection("courses").find({ _id: { $in: courseIds.map((id) => new Types.ObjectId(id)) } }).project({ code: 1, title: 1 }).toArray();
      const sections = await db.collection("sections").find({ _id: { $in: sectionIds.map((id) => new Types.ObjectId(id)) } }).project({ name: 1, code: 1 }).toArray();
      const courseById = new Map(courses.map((row) => [toId(row["_id"]), row]));
      const sectionById = new Map(sections.map((row) => [toId(row["_id"]), row]));
      let remindersSent = 0;
      const outstandingByFaculty = /* @__PURE__ */ new Map();
      for (const { occurrence, sessionState } of rows) {
        const userId = toId(occurrence.facultyUserId);
        const occurrenceId = toId(occurrence._id);
        const date = dateKey(occurrence.scheduledDate);
        const monitoringInput = {
          occurrenceState: occurrence.state,
          date,
          startTime: occurrence.scheduledStartTime,
          endTime: occurrence.scheduledEndTime,
          sessionState,
          graceMinutes: policy.graceMinutes,
          now,
          utcOffsetMinutes: offset
        };
        const status = deriveMonitoringStatus(monitoringInput);
        if (status === "submitted") {
          const update = await NotificationModel.updateMany(
            { occurrenceId: new Types.ObjectId(occurrenceId), resolvedAt: null },
            { $set: { resolvedAt: now } }
          );
          resolved += update.modifiedCount ?? 0;
          continue;
        }
        if (status === "cancelled" || status === "rescheduled") continue;
        if (isOutstanding(status)) {
          const course2 = courseById.get(toId(occurrence.courseId));
          const section2 = sectionById.get(toId(occurrence.sectionId));
          const action2 = actionFor({
            sessionId: toIdOrNull(occurrence.attendanceSessionId),
            offeringId: toId(occurrence.courseOfferingId),
            date,
            period: occurrence.period,
            today: dateKey(today)
          });
          const row = {
            occurrenceId,
            courseOfferingId: toId(occurrence.courseOfferingId),
            courseCode: String(course2?.["code"] ?? ""),
            courseTitle: String(course2?.["title"] ?? ""),
            sectionName: String(section2?.["name"] ?? section2?.["code"] ?? ""),
            date,
            startTime: occurrence.scheduledStartTime,
            endTime: occurrence.scheduledEndTime,
            period: occurrence.period,
            room: null,
            status,
            state: occurrence.state,
            attendanceSessionId: toIdOrNull(occurrence.attendanceSessionId),
            actionHref: action2.href,
            actionLabel: action2.label
          };
          const existing = outstandingByFaculty.get(userId) ?? [];
          existing.push(row);
          outstandingByFaculty.set(userId, existing);
        }
        const stage = dueReminderStage(
          monitoringInput,
          {
            firstReminderMinutes: policy.firstReminderMinutes,
            secondReminderMinutes: policy.secondReminderMinutes,
            dailySummaryTime: policy.dailySummaryTime
          }
        );
        if (!stage) continue;
        const dedupeKey = reminderKey(userId, occurrenceId, stage);
        const course = courseById.get(toId(occurrence.courseId));
        const section = sectionById.get(toId(occurrence.sectionId));
        const action = actionFor({
          sessionId: toIdOrNull(occurrence.attendanceSessionId),
          offeringId: toId(occurrence.courseOfferingId),
          date,
          period: occurrence.period,
          today: dateKey(nowLocal)
        });
        const subject = String(course?.["title"] ?? "your class");
        const sectionName = String(section?.["name"] ?? section?.["code"] ?? "");
        const window = `${occurrence.scheduledStartTime}\u2013${occurrence.scheduledEndTime}`;
        const inserted = await insertNotification({
          userId: new Types.ObjectId(userId),
          type: "attendance_reminder",
          priority: stage === "second" ? "high" : "normal",
          title: status === "draft" ? "Draft attendance not submitted" : "Attendance submission pending",
          body: status === "draft" ? `Attendance for ${subject}${sectionName ? `, ${sectionName}` : ""}, scheduled ${window} on ${date}, is saved as a draft and has not been submitted. Students cannot see a draft.` : `Attendance for ${subject}${sectionName ? `, ${sectionName}` : ""}, scheduled ${window} on ${date}, has not been submitted. Please complete the attendance record.`,
          link: action.href,
          refType: "class_occurrence",
          refId: new Types.ObjectId(occurrenceId),
          occurrenceId: new Types.ObjectId(occurrenceId),
          attendanceSessionId: occurrence.attendanceSessionId ? new Types.ObjectId(toId(occurrence.attendanceSessionId)) : null,
          reminderStage: stage,
          dedupeKey,
          read: false,
          readAt: null,
          resolvedAt: null,
          expiresAt: new Date(Date.now() + 30 * 864e5)
        });
        if (inserted) remindersSent += 1;
      }
      let digestsSent = 0;
      for (const [userId, outstanding] of outstandingByFaculty) {
        const lastSummary = await NotificationModel.findOne(
          { userId: new Types.ObjectId(userId), type: "attendance_digest" },
          { createdAt: 1 }
        ).sort({ createdAt: -1 }).lean();
        const lastSummaryDate = lastSummary ? dateKey(new Date(new Date(lastSummary.createdAt).getTime() + offset * 6e4)) : null;
        const { due } = isDailySummaryDue(
          {
            now,
            utcOffsetMinutes: offset,
            lastSummaryDate,
            outstandingCount: outstanding.length
          },
          {
            firstReminderMinutes: policy.firstReminderMinutes,
            secondReminderMinutes: policy.secondReminderMinutes,
            dailySummaryTime: policy.dailySummaryTime
          }
        );
        if (!due) continue;
        const subjects = [...new Set(outstanding.map((row) => row.courseTitle))].slice(0, 6);
        const digestKey = `attendance-digest:${userId}:${dateKey(today)}`;
        const inserted = await insertNotification({
          userId: new Types.ObjectId(userId),
          type: "attendance_digest",
          priority: "normal",
          title: `${outstanding.length} attendance ${outstanding.length === 1 ? "register" : "registers"} still pending`,
          body: `Still to submit: ${subjects.join("; ")}${subjects.length < outstanding.length ? `, and ${outstanding.length - subjects.length} more` : ""}. Open the attendance dashboard to clear them.`,
          link: "/faculty",
          refType: "attendance_digest",
          refId: null,
          occurrenceId: null,
          attendanceSessionId: null,
          reminderStage: "daily",
          dedupeKey: digestKey,
          read: false,
          readAt: null,
          resolvedAt: null,
          expiresAt: new Date(Date.now() + 30 * 864e5)
        });
        if (inserted) {
          digestsSent += 1;
          await deps.cache.invalidate({ groups: [CACHE_GROUPS.notifications] }).catch(() => void 0);
        }
      }
      if (remindersSent > 0 || digestsSent > 0) {
        await deps.cache.invalidate({ groups: [CACHE_GROUPS.notifications] }).catch(() => void 0);
      }
      const result = {
        scanned: rows.length,
        remindersSent,
        digestsSent,
        resolved,
        occurrencesGenerated: generated.created,
        durationMs: Date.now() - started
      };
      deps.logger.info(result, "attendance monitoring pass completed");
      return result;
    },
    async facultySummary(facultyUserId, range) {
      const db = deps.mongo.connection.db;
      if (!db) throw new Error("Mongo connection is not ready");
      const filter = {
        facultyUserId: new Types.ObjectId(facultyUserId),
        scheduledDate: { $gte: dateOf(range.from), $lte: dateOf(range.to) }
      };
      const offeringId = toIdOrNull(range.courseOfferingId);
      if (offeringId) filter["courseOfferingId"] = new Types.ObjectId(offeringId);
      const sectionId = toIdOrNull(range.sectionId);
      if (sectionId) filter["sectionId"] = new Types.ObjectId(sectionId);
      const occurrences = await ClassOccurrenceModel.find(filter).sort({ scheduledDate: 1, scheduledStartTime: 1 }).lean();
      const policy = await policyOf();
      const offset = await offsetMinutes();
      const now = /* @__PURE__ */ new Date();
      const todayLocal = dateOf(new Date(now.getTime() + offset * 6e4).toISOString().slice(0, 10));
      const sessionIds = occurrences.map((row) => toIdOrNull(row.attendanceSessionId)).filter((value) => value !== null).map((value) => new Types.ObjectId(value));
      const sessions = sessionIds.length > 0 ? await db.collection("attendance_sessions").find({ _id: { $in: sessionIds } }).project({ submissionState: 1 }).toArray() : [];
      const stateById = new Map(sessions.map((row) => [toId(row["_id"]), row["submissionState"]]));
      const courseIds = [...new Set(occurrences.map((row) => toId(row.courseId)))];
      const sectionIds = [...new Set(occurrences.map((row) => toId(row.sectionId)))];
      const [courses, sections] = await Promise.all([
        db.collection("courses").find({ _id: { $in: courseIds.map((id) => new Types.ObjectId(id)) } }).project({ code: 1, title: 1 }).toArray(),
        db.collection("sections").find({ _id: { $in: sectionIds.map((id) => new Types.ObjectId(id)) } }).project({ name: 1, code: 1 }).toArray()
      ]);
      const courseById = new Map(courses.map((row) => [toId(row["_id"]), row]));
      const sectionById = new Map(sections.map((row) => [toId(row["_id"]), row]));
      const classes = occurrences.map((row) => {
        const sessionState = row.attendanceSessionId ? stateById.get(toId(row.attendanceSessionId)) ?? "none" : "none";
        const status = deriveMonitoringStatus({
          occurrenceState: row.state,
          date: dateKey(row.scheduledDate),
          startTime: row.scheduledStartTime,
          endTime: row.scheduledEndTime,
          sessionState,
          graceMinutes: policy.graceMinutes,
          now,
          utcOffsetMinutes: offset
        });
        const action = status === "cancelled" || status === "rescheduled" ? { href: null, label: null } : actionFor({
          id: toId(row["_id"]),
          sessionId: toIdOrNull(row.attendanceSessionId),
          offeringId: toId(row.courseOfferingId),
          date: dateKey(row.scheduledDate),
          period: row.period,
          today: dateKey(todayLocal)
        });
        const course = courseById.get(toId(row.courseId));
        const section = sectionById.get(toId(row.sectionId));
        return {
          occurrenceId: toId(row["_id"]),
          courseOfferingId: toId(row.courseOfferingId),
          courseCode: String(course?.["code"] ?? ""),
          courseTitle: String(course?.["title"] ?? ""),
          sectionName: String(section?.["name"] ?? section?.["code"] ?? ""),
          date: dateKey(row.scheduledDate),
          startTime: row.scheduledStartTime,
          endTime: row.scheduledEndTime,
          period: row.period,
          room: row.room ?? null,
          status,
          state: row.state,
          attendanceSessionId: toIdOrNull(row.attendanceSessionId),
          actionHref: action.href,
          actionLabel: action.label
        };
      });
      const filtered = range.status ? classes.filter((row) => row.status === range.status) : classes;
      const counts = {
        total: classes.length,
        submitted: classes.filter((row) => row.status === "submitted").length,
        pending: classes.filter((row) => row.status === "pending").length,
        drafts: classes.filter((row) => row.status === "draft").length,
        upcoming: classes.filter((row) => row.status === "upcoming").length,
        cancelled: classes.filter((row) => row.status === "cancelled" || row.status === "rescheduled").length,
        awaitingSubmission: classes.filter((row) => row.status === "awaiting_submission").length
      };
      return { classes: filtered, counts, summary: buildSummary(counts, filtered) };
    },
    async resolveForOccurrence(occurrenceId) {
      const result = await NotificationModel.updateMany(
        { occurrenceId: new Types.ObjectId(occurrenceId), resolvedAt: null },
        { $set: { resolvedAt: /* @__PURE__ */ new Date() } }
      );
      if ((result.modifiedCount ?? 0) > 0) {
        await deps.cache.invalidate({ groups: [CACHE_GROUPS.notifications] }).catch(() => void 0);
      }
      return result.modifiedCount ?? 0;
    },
    async resolveForSession(sessionId) {
      const result = await NotificationModel.updateMany(
        { attendanceSessionId: new Types.ObjectId(sessionId), resolvedAt: null },
        { $set: { resolvedAt: /* @__PURE__ */ new Date() } }
      );
      if ((result.modifiedCount ?? 0) > 0) {
        await deps.cache.invalidate({ groups: [CACHE_GROUPS.notifications] }).catch(() => void 0);
      }
      return result.modifiedCount ?? 0;
    }
  };
}
function createTimetableGenerator(deps) {
  return async (horizonDays) => {
    const { createTimetableService: createTimetableService2 } = await Promise.resolve().then(() => (init_timetable_service(), timetable_service_exports));
    return createTimetableService2(deps).generateOccurrences(horizonDays);
  };
}
function buildSummary(counts, classes) {
  const scheduled = counts.total - counts.cancelled;
  if (scheduled === 0) {
    return counts.cancelled > 0 ? "Every class today was cancelled." : "No classes are scheduled for today.";
  }
  const owed = counts.pending + counts.drafts;
  const classNoun = scheduled === 1 ? "class" : "classes";
  if (owed === 0 && counts.awaitingSubmission === 0) {
    const remaining = counts.upcoming;
    if (remaining > 0) {
      return `You have ${scheduled} ${classNoun} today. ${counts.submitted} ${counts.submitted === 1 ? "register is" : "registers are"} submitted; ${remaining} still to come.`;
    }
    return `You have ${scheduled} ${classNoun} today, and every register is submitted.`;
  }
  const names = [
    ...new Set(
      classes.filter((row) => row.status === "pending" || row.status === "draft").map((row) => row.courseTitle)
    )
  ].filter(Boolean).slice(0, 3);
  const owedNoun = owed === 1 ? "register" : "registers";
  const named2 = names.length > 0 ? ` ${names.join(", ")} ${names.length === 1 ? "is" : "are"} still to submit.` : "";
  const draftNote = counts.drafts > 0 ? ` ${counts.drafts} ${counts.drafts === 1 ? "is a draft" : "are drafts"} and not yet submitted.` : "";
  return `You have ${scheduled} ${classNoun} today. ${owed} attendance ${owedNoun} still to submit.${named2}${draftNote}`;
}
var DEFAULT_UTC_OFFSET_MINUTES2;
var init_monitoring_service = __esm({
  "src/modules/monitoring/monitoring.service.ts"() {
    init_dist2();
    init_class_occurrence_model();
    init_notification_model();
    init_domains();
    init_serialisation();
    DEFAULT_UTC_OFFSET_MINUTES2 = 330;
  }
});
function objectId2(value) {
  if (!Types.ObjectId.isValid(value)) {
    throw academicRuleViolation("An identifier in this request is not valid");
  }
  return new Types.ObjectId(value);
}
function optionalObjectId2(value) {
  if (value instanceof Types.ObjectId) return value;
  const id = toId(value);
  return Types.ObjectId.isValid(id) ? new Types.ObjectId(id) : null;
}
function isAdministrator(principal) {
  return principal.roles.includes("admin") || principal.primaryRole === "admin";
}
function holds(principal, permission) {
  return hasPermission(principal.permissions, permission);
}
function assertPermission(principal, permission) {
  if (!holds(principal, permission)) throw permissionDenied(permission);
}
function isDuplicateKeyError4(error) {
  return typeof error === "object" && error !== null && error.code === 11e3;
}
function isNonEmptyString(value) {
  return typeof value === "string" && value.length > 0;
}
function utcMidnight2(calendarDate) {
  const parsed = /* @__PURE__ */ new Date(`${calendarDate}T00:00:00.000Z`);
  if (Number.isNaN(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== calendarDate) {
    throw academicRuleViolation(`\u201C${calendarDate}\u201D is not a valid calendar date`);
  }
  return parsed;
}
function calendarDayInZone(value, timeZone) {
  if (value === null || value === void 0) return null;
  if (typeof value === "string" && /^\d{4}-\d{2}-\d{2}$/.test(value)) return value;
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone,
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(date);
  const pick2 = (type) => parts.find((part) => part.type === type)?.value ?? "";
  const year = pick2("year");
  const month = pick2("month");
  const day = pick2("day");
  return year && month && day ? `${year}-${month}-${day}` : null;
}
function isSessionLocked(session, policy, now) {
  if (session.lockedAt) return true;
  if (!session.submittedAt) return false;
  if (!policy.lockAfterCorrectionWindow) return false;
  const elapsedMs = now.getTime() - new Date(session.submittedAt).getTime();
  return elapsedMs > policy.correctionWindowHours * 36e5;
}
function isWithinCorrectionWindow(session, policy, now) {
  if (!session.submittedAt) return true;
  if (!policy.lockAfterCorrectionWindow) return true;
  const elapsedMs = now.getTime() - new Date(session.submittedAt).getTime();
  return elapsedMs <= policy.correctionWindowHours * 36e5;
}
function csvCell(value) {
  return /[",\r\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
}
function safeFileName(value) {
  return value.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "") || "attendance";
}
function emptyCounts() {
  return { total: 0, present: 0, absent: 0, late: 0, excused: 0, unmarked: 0 };
}
function calendarDateOf(value) {
  if (typeof value === "string") return value.slice(0, 10);
  const iso = value.toISOString();
  return iso.slice(0, 10);
}
function sessionLabel(session) {
  return `${calendarDateOf(session.date)} ${session.slot}`.trim();
}
function createAttendanceService(deps) {
  async function loadSessionRow(sessionId) {
    const row = await AttendanceSessionModel.findById(sessionId).lean();
    if (!row) throw notFound("Attendance session", sessionId);
    return row;
  }
  async function loadRecordRow(recordId) {
    const row = await AttendanceRecordModel.findById(recordId).lean();
    if (!row) throw notFound("Attendance record", recordId);
    return row;
  }
  async function loadOfferingRow(offeringId) {
    const row = await CourseOfferingModel.findById(offeringId).lean();
    if (!row) throw notFound("Course offering", offeringId);
    return row;
  }
  async function loadTermRow(termId) {
    const id = optionalObjectId2(termId);
    if (!id) return null;
    return await deps.mongo.connection.collection(COLLECTIONS.academicTerms).findOne({ _id: id });
  }
  async function isActiveInstructor(userId, offeringId) {
    const assignment = await FacultyAssignmentModel.exists({
      courseOfferingId: objectId2(offeringId),
      facultyUserId: objectId2(userId),
      isActive: true
    });
    return assignment !== null;
  }
  async function resolveScope(principal, offeringId, adminBypassPermission) {
    const admin = isAdministrator(principal);
    const instructor = await isActiveInstructor(principal.userId, offeringId);
    if (!instructor && !(admin && (!adminBypassPermission || holds(principal, adminBypassPermission)))) {
      throw scopeDenied("You are not assigned to teach this course offering");
    }
    return { isInstructor: instructor, isAdmin: admin };
  }
  async function assertWithinRecordingWindow(calendarDate) {
    const settings = await deps.settings.get();
    const zone = settings.institution.timezone;
    const today = calendarDayInZone(/* @__PURE__ */ new Date(), zone);
    if (!today || calendarDate === today) return;
    if (calendarDate < today) {
      throw academicRuleViolation(
        `Attendance can only be recorded on the day of the class. ${calendarDate} has closed \u2014 ask an administrator to raise a correction if the register is genuinely missing.`,
        { date: calendarDate, today }
      );
    }
    throw academicRuleViolation(
      `Attendance cannot be recorded in advance. The register opens on ${calendarDate}.`,
      { date: calendarDate, today }
    );
  }
  async function assertDateWithinTerm(termId, calendarDate, requested) {
    const [settings, term] = await Promise.all([deps.settings.get(), loadTermRow(termId)]);
    if (!term) throw referentialIntegrity("The course offering's academic term is missing");
    const zone = settings.institution.timezone;
    const start = calendarDayInZone(term.startDate, zone);
    const end = calendarDayInZone(term.endDate, zone);
    const requestedDay = calendarDayInZone(requested, zone) ?? calendarDate;
    if (start && requestedDay < start) {
      throw academicRuleViolation(
        `This class falls before the start of ${term.name ?? "the academic term"} (${start})`,
        { date: calendarDate, termStart: start }
      );
    }
    if (end && requestedDay > end) {
      throw academicRuleViolation(
        `This class falls after the end of ${term.name ?? "the academic term"} (${end})`,
        { date: calendarDate, termEnd: end }
      );
    }
  }
  async function loadRoster(offeringId) {
    return await EnrolmentModel.aggregate([
      { $match: { courseOfferingId: objectId2(offeringId), status: "active" } },
      {
        $lookup: {
          from: COLLECTIONS.studentProfiles,
          localField: "studentUserId",
          foreignField: "userId",
          as: "profiles"
        }
      },
      {
        $project: {
          enrolmentId: "$_id",
          studentUserId: 1,
          enrollmentNumber: { $arrayElemAt: ["$profiles.enrollmentNumber", 0] },
          fullName: { $arrayElemAt: ["$profiles.fullName", 0] },
          photoUrl: { $arrayElemAt: ["$profiles.photoUrl", 0] },
          rollNumber: { $arrayElemAt: ["$profiles.rollNumber", 0] }
        }
      },
      { $sort: { enrollmentNumber: 1 } }
    ]);
  }
  async function loadUserRefs(ids) {
    const wanted = [...new Set(ids.map((value) => toId(value)).filter(isNonEmptyString))];
    const result = /* @__PURE__ */ new Map();
    if (wanted.length === 0) return result;
    const rows = await UserModel.find({ _id: { $in: wanted.map((id) => objectId2(id)) } }, { name: 1, email: 1 }).lean();
    for (const row of rows) result.set(toId(row._id), row);
    return result;
  }
  async function loadStudentIdentity(studentUserId) {
    const profile = await StudentProfileModel.findOne({ userId: objectId2(studentUserId) }).lean();
    if (profile) {
      return {
        id: studentUserId,
        enrollmentNumber: isNonEmptyString(profile.enrollmentNumber) ? profile.enrollmentNumber : "",
        fullName: isNonEmptyString(profile.fullName) ? profile.fullName : ""
      };
    }
    const user = await UserModel.findById(studentUserId).lean();
    return { id: studentUserId, enrollmentNumber: "", fullName: user?.name ?? "" };
  }
  async function buildSessionDetail(sessionId, principal) {
    const session = await loadSessionRow(sessionId);
    const { isInstructor, isAdmin: isAdmin2 } = await resolveScope(principal, toId(session.courseOfferingId));
    const [labels, roster, records, policy, userRefs] = await Promise.all([
      loadOfferingLabels(deps, [toId(session.courseOfferingId)]),
      loadRoster(toId(session.courseOfferingId)),
      AttendanceRecordModel.find({ sessionId: objectId2(toId(session._id)) }).lean(),
      deps.settings.resolveAttendancePolicy({
        courseOfferingId: toId(session.courseOfferingId),
        programmeId: toId(session.programmeId) || null
      }),
      loadUserRefs([session.markedByUserId, session.cancelledByUserId].filter(Boolean))
    ]);
    const recordByStudent = new Map(records.map((record) => [toId(record.studentUserId), record]));
    const now = /* @__PURE__ */ new Date();
    const locked = isSessionLocked(session, policy.policy, now);
    const canEdit = locked ? isAdmin2 : isInstructor && (session.submissionState === "draft" || isWithinCorrectionWindow(session, policy.policy, now) || holds(principal, "attendance:record:correct"));
    const offering = labels.get(toId(session.courseOfferingId)) ?? {
      id: toId(session.courseOfferingId),
      courseCode: "",
      courseTitle: "",
      sectionName: "",
      termName: ""
    };
    return toAttendanceSessionDetail(
      toAttendanceSessionDto(session, {
        offering,
        markedBy: session.markedByUserId ? userRefs.get(toId(session.markedByUserId)) ?? null : null,
        cancelledBy: session.cancelledByUserId ? userRefs.get(toId(session.cancelledByUserId)) ?? null : null,
        isLocked: locked,
        canEdit
      }),
      roster.map(
        (row) => toSessionRosterEntry({
          enrolmentId: row.enrolmentId,
          studentUserId: row.studentUserId,
          enrollmentNumber: isNonEmptyString(row.enrollmentNumber) ? row.enrollmentNumber : "",
          fullName: isNonEmptyString(row.fullName) ? row.fullName : "",
          photoUrl: row.photoUrl ?? null,
          rollNumber: row.rollNumber ?? null,
          record: recordByStudent.get(toId(row.studentUserId)) ?? null
        })
      ),
      policy.policy
    );
  }
  async function recomputeCounts(sessionObjectId, offeringObjectId, session) {
    const [statusRows, rosterTotal] = await Promise.all([
      AttendanceRecordModel.find({ sessionId: sessionObjectId }, { status: 1 }).session(session).lean(),
      EnrolmentModel.countDocuments({ courseOfferingId: offeringObjectId, status: "active" }).session(session)
    ]);
    const counts = emptyCounts();
    counts.total = rosterTotal;
    for (const row of statusRows) {
      if (row.status === "present") counts.present += 1;
      else if (row.status === "absent") counts.absent += 1;
      else if (row.status === "late") counts.late += 1;
      else if (row.status === "excused") counts.excused += 1;
    }
    counts.unmarked = Math.max(0, rosterTotal - statusRows.length);
    return counts;
  }
  async function invalidate(plan) {
    await deps.cache.invalidate(plan);
  }
  function invalidationForOffering(offeringId, studentUserIds) {
    const domains = studentUserIds.flatMap((studentUserId) => [
      { group: CACHE_GROUPS.attendance, domain: attendanceDomains.summaryForStudent(studentUserId) },
      { group: CACHE_GROUPS.attendance, domain: attendanceDomains.historyForStudent(studentUserId) }
    ]);
    return {
      groups: [CACHE_GROUPS.dashboards, CACHE_GROUPS.reports],
      domains: [
        ...domains,
        { group: CACHE_GROUPS.attendance, domain: attendanceDomains.sessionsForOffering(offeringId) },
        { group: CACHE_GROUPS.attendance, domain: attendanceDomains.reportForOffering(offeringId) }
      ]
    };
  }
  function dedupeRecords(records) {
    const map = /* @__PURE__ */ new Map();
    for (const record of records) map.set(record.studentUserId, record.status);
    return [...map.entries()].map(([studentUserId, status]) => ({ studentUserId, status }));
  }
  async function linkOccurrenceAndResolve(sessionId) {
    const session = await AttendanceSessionModel.findById(sessionId).lean();
    if (!session) return;
    const { ClassOccurrenceModel: ClassOccurrenceModel2 } = await Promise.resolve().then(() => (init_class_occurrence_model(), class_occurrence_model_exports));
    const dateKey = new Date(session.date).toISOString().slice(0, 10);
    const occurrence = await ClassOccurrenceModel2.findOneAndUpdate(
      {
        courseOfferingId: session.courseOfferingId,
        scheduledDate: /* @__PURE__ */ new Date(`${dateKey}T00:00:00.000Z`),
        period: session.slot,
        state: "scheduled"
      },
      { $set: { attendanceSessionId: session._id } },
      { returnDocument: "after" }
    );
    if (!occurrence) return;
    const { createMonitoringService: createMonitoringService2 } = await Promise.resolve().then(() => (init_monitoring_service(), monitoring_service_exports));
    await createMonitoringService2(deps).resolveForOccurrence(toId(occurrence._id));
  }
  return {
    async createSession(input, principal, context) {
      const offering = await loadOfferingRow(input.courseOfferingId);
      await resolveScope(principal, input.courseOfferingId, "attendance:read:any");
      const requestedDate = utcMidnight2(input.date);
      await assertDateWithinTerm(offering.termId, input.date, requestedDate);
      await assertWithinRecordingWindow(input.date);
      const created = await withTransaction(
        deps.mongo,
        async (session2) => {
          let document;
          try {
            const [inserted] = await AttendanceSessionModel.create(
              [
                {
                  courseOfferingId: objectId2(input.courseOfferingId),
                  sectionId: objectId2(toId(offering.sectionId)),
                  termId: objectId2(toId(offering.termId)),
                  programmeId: objectId2(toId(offering.programmeId)),
                  facultyUserId: objectId2(principal.userId),
                  markedByUserId: null,
                  date: requestedDate,
                  slot: input.slot,
                  startTime: input.startTime ?? null,
                  endTime: input.endTime ?? null,
                  topic: input.topic ?? null,
                  status: "held",
                  submissionState: "draft",
                  counts: emptyCounts(),
                  createdBy: objectId2(principal.userId),
                  updatedBy: objectId2(principal.userId)
                }
              ],
              { session: session2 ?? void 0 }
            );
            document = inserted;
          } catch (error) {
            if (isDuplicateKeyError4(error)) {
              throw duplicateRecord(
                `An attendance session already exists for this class and period (${input.slot})`,
                { slot: input.slot, date: input.date }
              );
            }
            throw error;
          }
          await deps.audit.record({
            action: "attendance.session_created",
            resourceType: "attendance_session",
            resourceId: toId(document._id),
            resourceLabel: `${input.date} ${input.slot}`,
            actor: { userId: principal.userId, role: principal.primaryRole, name: null },
            changes: [
              { field: "slot", before: null, after: input.slot },
              { field: "date", before: null, after: input.date }
            ],
            requestId: context?.requestId ?? null,
            ipAddress: context?.ipAddress ?? null,
            userAgent: context?.userAgent ?? null,
            session: session2
          });
          return toId(document._id);
        },
        { logger: deps.logger, label: "attendance.createSession" }
      );
      await invalidate(invalidationForOffering(input.courseOfferingId, []));
      const session = await loadSessionRow(created);
      const labels = await loadOfferingLabels(deps, [input.courseOfferingId]);
      return toAttendanceSessionDto(session, {
        offering: labels.get(input.courseOfferingId) ?? {
          id: input.courseOfferingId,
          courseCode: "",
          courseTitle: "",
          sectionName: "",
          termName: ""
        },
        isLocked: false,
        canEdit: true
      });
    },
    async getSession(sessionId, principal) {
      return buildSessionDetail(sessionId, principal);
    },
    async saveRoster(sessionId, input, principal, context) {
      const now = /* @__PURE__ */ new Date();
      const records = dedupeRecords(input.records);
      const existing = sessionId ? await loadSessionRow(sessionId) : null;
      const offeringId = existing ? toId(existing.courseOfferingId) : input.session?.courseOfferingId;
      if (!offeringId) {
        throw academicRuleViolation(
          "Describe the class (offering, date and period) to create its first attendance session"
        );
      }
      const { isInstructor, isAdmin: isAdmin2 } = await resolveScope(principal, offeringId);
      if (!isInstructor && !isAdmin2) throw scopeDenied("You are not assigned to teach this course offering");
      const policyResolution = await deps.settings.resolveAttendancePolicy({
        courseOfferingId: offeringId,
        programmeId: existing ? toId(existing.programmeId) || null : null
      });
      if (existing) {
        if (existing.status === "cancelled") {
          throw invalidStateTransition(
            "This class is cancelled, so its roster can no longer be submitted or edited"
          );
        }
        if (isSessionLocked(existing, policyResolution.policy, now) && !isAdmin2) {
          throw recordLocked(
            "The correction window for this class has closed; raise a correction request instead"
          );
        }
      }
      const enrolmentRows = await EnrolmentModel.find({
        courseOfferingId: objectId2(offeringId),
        status: "active",
        studentUserId: { $in: records.map((record) => objectId2(record.studentUserId)) }
      }).lean();
      const enrolmentByStudent = new Map(enrolmentRows.map((row) => [toId(row.studentUserId), row]));
      const unknownStudents = records.map((record) => record.studentUserId).filter((studentUserId) => !enrolmentByStudent.has(studentUserId));
      if (unknownStudents.length > 0) {
        throw academicRuleViolation(
          "Some students are not actively enrolled on this course offering",
          { studentUserIds: unknownStudents }
        );
      }
      const result = await withTransaction(
        deps.mongo,
        async (session) => {
          let current = existing;
          if (!current) {
            const info = input.session;
            if (!info) {
              throw academicRuleViolation(
                "Describe the class (offering, date and period) to create its first attendance session"
              );
            }
            const offering = await loadOfferingRow(info.courseOfferingId);
            const requestedDate = utcMidnight2(info.date);
            await assertDateWithinTerm(offering.termId, info.date, requestedDate);
            await assertWithinRecordingWindow(info.date);
            try {
              const [inserted] = await AttendanceSessionModel.create(
                [
                  {
                    courseOfferingId: objectId2(info.courseOfferingId),
                    sectionId: objectId2(toId(offering.sectionId)),
                    termId: objectId2(toId(offering.termId)),
                    programmeId: objectId2(toId(offering.programmeId)),
                    facultyUserId: objectId2(principal.userId),
                    markedByUserId: principal.userId,
                    date: requestedDate,
                    slot: info.slot,
                    startTime: info.startTime ?? null,
                    endTime: info.endTime ?? null,
                    topic: info.topic ?? null,
                    status: "held",
                    submissionState: "draft",
                    counts: emptyCounts(),
                    createdBy: principal.userId,
                    updatedBy: principal.userId
                  }
                ],
                { session: session ?? void 0 }
              );
              current = inserted;
              await deps.audit.record({
                action: "attendance.session_created",
                resourceType: "attendance_session",
                resourceId: toId(current._id),
                resourceLabel: `${info.date} ${info.slot}`,
                actor: { userId: principal.userId, role: principal.primaryRole, name: null },
                changes: [{ field: "slot", before: null, after: info.slot }],
                requestId: context?.requestId ?? null,
                session
              });
            } catch (error) {
              if (isDuplicateKeyError4(error)) {
                throw duplicateRecord(
                  `An attendance session already exists for this class and period (${info.slot})`,
                  { slot: info.slot, date: info.date }
                );
              }
              throw error;
            }
          }
          const sessionObjectId = objectId2(toId(current._id));
          const offeringObjectId = objectId2(toId(current.courseOfferingId));
          const existingRecords = await AttendanceRecordModel.find({ sessionId: sessionObjectId }).session(session).lean();
          const existingByStudent = new Map(
            existingRecords.map((record) => [toId(record.studentUserId), record])
          );
          const changes = [];
          for (const item of records) {
            const enrolment = enrolmentByStudent.get(item.studentUserId);
            if (!enrolment) continue;
            const record = existingByStudent.get(item.studentUserId);
            if (record) {
              if (record.status === item.status) continue;
              const updated = await AttendanceRecordModel.findOneAndUpdate(
                { _id: record._id, version: record.version },
                {
                  $set: {
                    status: item.status,
                    markedAt: now,
                    markedByUserId: objectId2(principal.userId),
                    updatedBy: principal.userId
                  },
                  $inc: { version: 1 }
                },
                { new: true, session }
              );
              if (!updated) {
                throw conflict("This roster was changed by someone else. Reload and apply your changes.");
              }
              changes.push({ studentUserId: item.studentUserId, from: record.status, to: item.status });
            } else {
              try {
                await AttendanceRecordModel.create(
                  [
                    {
                      sessionId: sessionObjectId,
                      courseOfferingId: offeringObjectId,
                      sectionId: objectId2(toId(current.sectionId)),
                      termId: objectId2(toId(current.termId)),
                      studentUserId: objectId2(item.studentUserId),
                      enrolmentId: objectId2(toId(enrolment._id)),
                      status: item.status,
                      markedAt: now,
                      markedByUserId: objectId2(principal.userId),
                      createdBy: objectId2(principal.userId),
                      updatedBy: objectId2(principal.userId)
                    }
                  ],
                  { session: session ?? void 0 }
                );
              } catch (error) {
                if (isDuplicateKeyError4(error)) {
                  throw conflict("This roster was changed by someone else. Reload and apply your changes.");
                }
                throw error;
              }
              changes.push({ studentUserId: item.studentUserId, from: null, to: item.status });
            }
          }
          const counts = await recomputeCounts(sessionObjectId, offeringObjectId, session);
          const submissionState = input.mode === "submit" ? "submitted" : current.submissionState === "submitted" ? "submitted" : "draft";
          const setFields = {
            counts,
            submissionState,
            markedByUserId: objectId2(principal.userId),
            updatedBy: principal.userId
          };
          if (input.mode === "submit" && !current.submittedAt) setFields.submittedAt = now;
          const filter = { _id: sessionObjectId };
          if (input.expectedVersion !== void 0) filter.version = input.expectedVersion;
          const updatedSession = await AttendanceSessionModel.findOneAndUpdate(
            filter,
            { $set: setFields, $inc: { version: 1 } },
            { new: true, session }
          );
          if (!updatedSession) {
            throw conflict("This roster was changed by someone else. Reload and apply your changes.");
          }
          await deps.audit.record({
            action: input.mode === "submit" ? "attendance.roster_submitted" : "attendance.roster_drafted",
            resourceType: "attendance_session",
            resourceId: toId(sessionObjectId),
            resourceLabel: sessionLabel(current),
            actor: { userId: principal.userId, role: principal.primaryRole, name: null },
            changes: [
              ...current.submissionState !== submissionState ? [{ field: "submissionState", before: current.submissionState, after: submissionState }] : [],
              ...changes.map((change) => ({
                field: `record_status:${change.studentUserId}`,
                before: change.from,
                after: change.to
              }))
            ],
            requestId: context?.requestId ?? null,
            ipAddress: context?.ipAddress ?? null,
            userAgent: context?.userAgent ?? null,
            session
          });
          return {
            sessionId: toId(sessionObjectId),
            affectedStudentIds: records.map((record) => record.studentUserId)
          };
        },
        { logger: deps.logger, label: "attendance.saveRoster" }
      );
      await invalidate(invalidationForOffering(offeringId, result.affectedStudentIds));
      if (input.mode === "submit") {
        try {
          await linkOccurrenceAndResolve(result.sessionId);
        } catch (error) {
          deps.logger.warn(
            { err: error, sessionId: result.sessionId },
            "attendance submitted but monitoring bookkeeping failed; the next pass will repair it"
          );
        }
      }
      return buildSessionDetail(result.sessionId, principal);
    },
    async correctRecord(recordId, input, principal, context) {
      const reason = input.reason.trim();
      if (reason.length < 3) {
        throw academicRuleViolation("Give a reason for the correction");
      }
      assertPermission(principal, "attendance:record:correct");
      const record = await loadRecordRow(recordId);
      const session = await loadSessionRow(toId(record.sessionId));
      const offeringId = toId(session.courseOfferingId);
      const { isAdmin: isAdmin2 } = await resolveScope(principal, offeringId);
      if (session.status === "cancelled") {
        throw invalidStateTransition("This class is cancelled, so it has no live attendance to correct");
      }
      const policyResolution = await deps.settings.resolveAttendancePolicy({
        courseOfferingId: offeringId,
        programmeId: toId(session.programmeId) || null
      });
      if (isSessionLocked(session, policyResolution.policy, /* @__PURE__ */ new Date()) && !isAdmin2) {
        throw recordLocked(
          "The correction window for this class has closed; raise a correction request instead"
        );
      }
      const now = /* @__PURE__ */ new Date();
      const updated = await withTransaction(
        deps.mongo,
        async (dbSession) => {
          const filter = { _id: objectId2(recordId) };
          if (input.expectedVersion !== void 0) filter.version = input.expectedVersion;
          const document = await AttendanceRecordModel.findOneAndUpdate(
            filter,
            {
              $set: {
                status: input.status,
                correctedAt: now,
                correctedByUserId: objectId2(principal.userId),
                correctionReason: reason,
                markedByUserId: objectId2(principal.userId),
                updatedBy: principal.userId
              },
              $inc: { version: 1, correctionCount: 1 }
            },
            { new: true, session: dbSession }
          );
          if (!document) {
            throw conflict("This mark was changed by someone else. Reload and apply your changes.");
          }
          const counts = await recomputeCounts(
            objectId2(toId(session._id)),
            objectId2(offeringId),
            dbSession
          );
          await AttendanceSessionModel.updateOne(
            { _id: objectId2(toId(session._id)) },
            { $set: { counts, updatedBy: objectId2(principal.userId) } },
            { session: dbSession ?? void 0 }
          );
          await deps.audit.record({
            action: "attendance.record_corrected",
            resourceType: "attendance_session",
            resourceId: toId(session._id),
            resourceLabel: sessionLabel(session),
            actor: { userId: principal.userId, role: principal.primaryRole, name: null },
            changes: [
              {
                field: `record_status:${toId(record.studentUserId)}`,
                before: record.status,
                after: input.status
              }
            ],
            reason,
            requestId: context?.requestId ?? null,
            ipAddress: context?.ipAddress ?? null,
            userAgent: context?.userAgent ?? null,
            session: dbSession
          });
          return document;
        },
        { logger: deps.logger, label: "attendance.correctRecord" }
      );
      await invalidate(invalidationForOffering(offeringId, [toId(record.studentUserId)]));
      const [student, userRefs] = await Promise.all([
        loadStudentIdentity(toId(record.studentUserId)),
        loadUserRefs([updated.markedByUserId, updated.correctedByUserId].filter(Boolean))
      ]);
      return toAttendanceRecordDto(updated, {
        student,
        policy: policyResolution.policy,
        markedBy: updated.markedByUserId ? userRefs.get(toId(updated.markedByUserId)) ?? null : null,
        correctedBy: updated.correctedByUserId ? userRefs.get(toId(updated.correctedByUserId)) ?? null : null
      });
    },
    async cancelSession(sessionId, input, principal, context) {
      const session = await loadSessionRow(sessionId);
      const offeringId = toId(session.courseOfferingId);
      const { isAdmin: isAdmin2 } = await resolveScope(principal, offeringId);
      if (session.status === "cancelled") {
        throw invalidStateTransition("This class is already cancelled");
      }
      const now = /* @__PURE__ */ new Date();
      const result = await withTransaction(
        deps.mongo,
        async (dbSession) => {
          const updated = await AttendanceSessionModel.findOneAndUpdate(
            { _id: objectId2(sessionId), status: "held" },
            {
              $set: {
                status: "cancelled",
                cancelledAt: now,
                cancelledByUserId: objectId2(principal.userId),
                cancellationReason: input.reason,
                updatedBy: principal.userId
              },
              $inc: { version: 1 }
            },
            { new: true, session: dbSession }
          );
          if (!updated) {
            throw conflict("This session was changed by someone else. Reload and try again.");
          }
          const counts = await recomputeCounts(
            objectId2(sessionId),
            objectId2(offeringId),
            dbSession
          );
          const records = await AttendanceRecordModel.find({ sessionId: objectId2(sessionId) }).session(dbSession).lean();
          await AttendanceSessionModel.updateOne(
            { _id: objectId2(sessionId) },
            { $set: { counts } },
            { session: dbSession ?? void 0 }
          );
          await deps.audit.record({
            action: "attendance.session_cancelled",
            resourceType: "attendance_session",
            resourceId: sessionId,
            resourceLabel: sessionLabel(session),
            actor: { userId: principal.userId, role: principal.primaryRole, name: null },
            changes: [{ field: "status", before: "held", after: "cancelled" }],
            reason: input.reason,
            requestId: context?.requestId ?? null,
            ipAddress: context?.ipAddress ?? null,
            userAgent: context?.userAgent ?? null,
            session: dbSession
          });
          return {
            document: updated,
            studentIds: records.map((record) => toId(record.studentUserId))
          };
        },
        { logger: deps.logger, label: "attendance.cancelSession" }
      );
      await invalidate(invalidationForOffering(offeringId, result.studentIds));
      const labels = await loadOfferingLabels(deps, [offeringId]);
      const userRefs = await loadUserRefs([result.document.cancelledByUserId].filter(Boolean));
      return toAttendanceSessionDto(result.document, {
        offering: labels.get(offeringId) ?? {
          id: offeringId,
          courseCode: "",
          courseTitle: "",
          sectionName: "",
          termName: ""
        },
        cancelledBy: result.document.cancelledByUserId ? userRefs.get(toId(result.document.cancelledByUserId)) ?? null : null,
        isLocked: true,
        canEdit: false
      });
    },
    async reopenSession(sessionId, principal, context) {
      if (!isAdministrator(principal)) {
        throw permissionDenied("attendance:record:correct");
      }
      assertPermission(principal, "attendance:record:correct");
      const session = await loadSessionRow(sessionId);
      if (session.status === "cancelled") {
        throw invalidStateTransition("A cancelled class cannot be reopened for editing");
      }
      if (!session.submittedAt && !session.lockedAt) {
        throw invalidStateTransition("This session is already open for editing");
      }
      const updated = await withTransaction(
        deps.mongo,
        async (dbSession) => {
          const document = await AttendanceSessionModel.findOneAndUpdate(
            { _id: objectId2(sessionId) },
            {
              $set: {
                submittedAt: null,
                lockedAt: null,
                lockedByUserId: null,
                updatedBy: principal.userId
              },
              $inc: { version: 1 }
            },
            { new: true, session: dbSession }
          );
          if (!document) throw conflict("This session was changed by someone else. Reload and try again.");
          await deps.audit.record({
            action: "attendance.session_reopened",
            resourceType: "attendance_session",
            resourceId: sessionId,
            resourceLabel: sessionLabel(session),
            actor: { userId: principal.userId, role: principal.primaryRole, name: null },
            changes: [{ field: "submittedAt", before: session.submittedAt ?? null, after: null }],
            reason: null,
            requestId: context?.requestId ?? null,
            ipAddress: context?.ipAddress ?? null,
            userAgent: context?.userAgent ?? null,
            session: dbSession
          });
          return document;
        },
        { logger: deps.logger, label: "attendance.reopenSession" }
      );
      const offeringId = toId(updated.courseOfferingId);
      await invalidate(invalidationForOffering(offeringId, []));
      const labels = await loadOfferingLabels(deps, [offeringId]);
      return toAttendanceSessionDto(updated, {
        offering: labels.get(offeringId) ?? {
          id: offeringId,
          courseCode: "",
          courseTitle: "",
          sectionName: "",
          termName: ""
        },
        isLocked: false,
        canEdit: true
      });
    },
    async sessionHistory(sessionId, principal) {
      const session = await loadSessionRow(sessionId);
      await resolveScope(principal, toId(session.courseOfferingId));
      const entries = await AuditLogModel.find({
        resourceType: "attendance_session",
        resourceId: new Types.ObjectId(toId(session._id))
      }).sort({ at: 1 }).limit(200).lean();
      const actionMap = {
        "attendance.session_created": "session_created",
        "attendance.roster_drafted": "roster_saved",
        "attendance.roster_submitted": "roster_submitted",
        "attendance.record_corrected": "record_corrected",
        "attendance.session_cancelled": "session_cancelled",
        "attendance.session_reopened": "session_reopened"
      };
      const studentIds = /* @__PURE__ */ new Set();
      for (const entry of entries) {
        for (const change of entry.changes ?? []) {
          if (change.field.startsWith("record_status:")) {
            studentIds.add(change.field.slice("record_status:".length));
          }
        }
      }
      const nameByStudent = /* @__PURE__ */ new Map();
      if (studentIds.size > 0) {
        const profiles = await StudentProfileModel.find(
          { userId: { $in: [...studentIds].map((id) => objectId2(id)) } },
          { userId: 1, fullName: 1 }
        ).lean();
        for (const profile of profiles) {
          nameByStudent.set(toId(profile.userId), profile.fullName ?? "");
        }
      }
      const result = [];
      for (const entry of entries) {
        const action = actionMap[entry.action];
        if (!action) continue;
        const changes = (entry.changes ?? []).slice(0, 50).map((change) => {
          if (change.field.startsWith("record_status:")) {
            const studentUserId = change.field.slice("record_status:".length);
            return {
              studentUserId,
              studentName: nameByStudent.get(studentUserId) ?? null,
              from: typeof change.before === "string" ? change.before : null,
              to: typeof change.after === "string" ? change.after : null
            };
          }
          return {
            studentUserId: null,
            studentName: null,
            from: typeof change.before === "string" ? change.before : null,
            to: typeof change.after === "string" ? change.after : null
          };
        });
        result.push({
          id: toId(entry._id),
          action,
          actor: entry.actorUserId ? {
            id: toId(entry.actorUserId),
            name: entry.actorName ?? "",
            email: null,
            photoUrl: null
          } : null,
          at: new Date(entry.at).toISOString(),
          reason: entry.reason ?? null,
          changes,
          requestId: entry.requestId ?? null
        });
      }
      return result;
    },
    async listSessions(query, principal) {
      const filter = {};
      if (query.courseOfferingId) filter.courseOfferingId = objectId2(query.courseOfferingId);
      if (query.termId) filter.termId = objectId2(query.termId);
      if (query.sectionId) filter.sectionId = objectId2(query.sectionId);
      if (query.facultyUserId) filter.facultyUserId = objectId2(query.facultyUserId);
      if (query.status) filter.status = query.status;
      if (query.submissionState) filter.submissionState = query.submissionState;
      if (query.from || query.to) {
        filter.date = {
          ...query.from ? { $gte: utcMidnight2(query.from) } : {},
          ...query.to ? { $lte: utcMidnight2(query.to) } : {}
        };
      }
      const restrictToOwn = query.mine || !holds(principal, "attendance:read:any");
      if (restrictToOwn) {
        const assigned = await FacultyAssignmentModel.find({
          facultyUserId: objectId2(principal.userId),
          isActive: true
        }).lean();
        let allowed = assigned.map((row) => toId(row.courseOfferingId)).filter(isNonEmptyString);
        if (query.courseOfferingId) {
          allowed = allowed.filter((id) => id === query.courseOfferingId);
        }
        filter.courseOfferingId = { $in: allowed.map((id) => objectId2(id)) };
        if (query.facultyUserId && query.facultyUserId !== principal.userId) {
          filter.facultyUserId = objectId2(query.facultyUserId);
        }
      }
      const sortBy = query.sortBy === "createdAt" || query.sortBy === "updatedAt" ? query.sortBy : "date";
      const sortDir = query.sortDir === "asc" ? 1 : -1;
      const page = query.page ?? 1;
      const pageSize = query.pageSize ?? 25;
      const facets = await AttendanceSessionModel.aggregate([
        { $match: filter },
        { $sort: { [sortBy]: sortDir, _id: sortDir } },
        {
          $facet: {
            rows: [{ $skip: (page - 1) * pageSize }, { $limit: pageSize }],
            total: [{ $count: "value" }]
          }
        }
      ]);
      const rows = facets[0]?.rows ?? [];
      const total = facets[0]?.total?.[0]?.value ?? 0;
      const offeringIds = [...new Set(rows.map((row) => toId(row.courseOfferingId)))];
      const [labels, userRefs] = await Promise.all([
        loadOfferingLabels(deps, offeringIds),
        loadUserRefs(
          rows.flatMap((row) => [row.markedByUserId, row.cancelledByUserId]).filter(Boolean)
        )
      ]);
      const policyByOffering = /* @__PURE__ */ new Map();
      for (const row of rows) {
        const offeringId = toId(row.courseOfferingId);
        if (policyByOffering.has(offeringId)) continue;
        const resolved = await deps.settings.resolveAttendancePolicy({
          courseOfferingId: offeringId,
          programmeId: toId(row.programmeId) || null
        });
        policyByOffering.set(offeringId, resolved.policy);
      }
      const now = /* @__PURE__ */ new Date();
      const dtos = rows.map((row) => {
        const offeringId = toId(row.courseOfferingId);
        const policy = policyByOffering.get(offeringId);
        const locked = policy ? isSessionLocked(row, policy, now) : row.lockedAt !== null;
        const isInstructor = toId(row.facultyUserId) === principal.userId;
        const canEdit = locked ? isAdministrator(principal) : isInstructor && (row.submissionState === "draft" || (policy ? isWithinCorrectionWindow(row, policy, now) : true) || holds(principal, "attendance:record:correct"));
        return toAttendanceSessionDto(row, {
          offering: labels.get(offeringId) ?? {
            id: offeringId,
            courseCode: "",
            courseTitle: "",
            sectionName: "",
            termName: ""
          },
          markedBy: row.markedByUserId ? userRefs.get(toId(row.markedByUserId)) ?? null : null,
          cancelledBy: row.cancelledByUserId ? userRefs.get(toId(row.cancelledByUserId)) ?? null : null,
          isLocked: locked,
          canEdit
        });
      });
      return { rows: dtos, total, page, pageSize };
    },
    async exportRegister(offeringId, range, principal, context) {
      assertPermission(principal, "attendance:export");
      await resolveScope(principal, offeringId);
      const dateFilter = {};
      if (range.from) dateFilter.$gte = utcMidnight2(range.from);
      if (range.to) dateFilter.$lte = utcMidnight2(range.to);
      const sessions = await AttendanceSessionModel.find({
        courseOfferingId: objectId2(offeringId),
        submissionState: "submitted",
        status: "held",
        ...Object.keys(dateFilter).length > 0 ? { date: dateFilter } : {}
      }).sort({ date: 1, slot: 1 }).lean();
      const [roster, labels] = await Promise.all([
        loadRoster(offeringId),
        loadOfferingLabels(deps, [offeringId])
      ]);
      const sessionIds = sessions.map((session) => optionalObjectId2(session._id)).filter(
        (id) => id !== null
      );
      const records = sessionIds.length === 0 ? [] : await AttendanceRecordModel.find(
        { sessionId: { $in: sessionIds } },
        { sessionId: 1, studentUserId: 1, status: 1 }
      ).lean();
      const statusByKey = new Map(
        records.map((record) => [`${toId(record.sessionId)}::${toId(record.studentUserId)}`, record.status])
      );
      const header = [
        "Enrollment Number",
        "Student Name",
        ...sessions.map((session) => `${toId(session.date).slice(0, 10)} ${session.slot}`.trim())
      ];
      const lines = [header.map(csvCell).join(",")];
      for (const student of roster) {
        const studentUserId = toId(student.studentUserId);
        const cells = sessions.map(
          (session) => statusByKey.get(`${toId(session._id)}::${studentUserId}`) ?? ""
        );
        lines.push(
          [
            isNonEmptyString(student.enrollmentNumber) ? student.enrollmentNumber : "",
            isNonEmptyString(student.fullName) ? student.fullName : "",
            ...cells
          ].map(csvCell).join(",")
        );
      }
      const label = labels.get(offeringId);
      const code = label?.courseCode ?? offeringId;
      const suffix = [range.from ?? "start", range.to ?? "end"].join("_");
      const fileName = `${safeFileName(`attendance-register-${code}-${suffix}`)}.csv`;
      await deps.audit.record({
        action: "data.exported",
        resourceType: "course_offering",
        resourceId: offeringId,
        resourceLabel: label?.courseTitle ?? null,
        actor: { userId: principal.userId, role: principal.primaryRole, name: null },
        changes: [
          { field: "rows", before: null, after: String(roster.length) },
          { field: "sessions", before: null, after: String(sessions.length) }
        ],
        requestId: context?.requestId ?? null,
        ipAddress: context?.ipAddress ?? null,
        userAgent: context?.userAgent ?? null
      });
      return { fileName, csv: lines.join("\r\n") };
    },
    async assertOfferingReadable(offeringId, principal) {
      await resolveScope(principal, offeringId);
    }
  };
}
var init_attendance_service = __esm({
  "src/modules/attendance/attendance.service.ts"() {
    init_dist();
    init_domains();
    init_schema_conventions();
    init_app_error();
    init_mongo();
    init_serialisation();
    init_faculty_assignment_model();
    init_audit_model();
    init_course_offering_model();
    init_enrolment_model();
    init_student_profile_model();
    init_user_model();
    init_attendance_record_model();
    init_attendance_session_model();
    init_attendance_summary_service();
    init_attendance_serialiser();
  }
});
function createAttendanceRouter(deps) {
  const router = Router();
  const attendance = createAttendanceService(deps);
  const summaries = createAttendanceSummaryService(deps);
  function auditContextOf(request) {
    const userAgent = request.headers["user-agent"];
    return {
      requestId: getRequestId(request),
      ipAddress: request.ip ?? null,
      userAgent: typeof userAgent === "string" ? userAgent : null
    };
  }
  router.get(
    "/attendance/sessions",
    deps.authenticate,
    deps.requirePermission("attendance:read:any"),
    validateQuery(listAttendanceSessionsQuerySchema),
    (request, response, next) => {
      void (async () => {
        try {
          const query = queryOf(request);
          const result = await attendance.listSessions(query, principalOf(request));
          sendPaginated(
            response,
            result.rows,
            buildPaginationMeta(result.page, result.pageSize, result.total)
          );
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/attendance/sessions",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("attendance:session:create"),
    deps.idempotency,
    validateBody(createAttendanceSessionRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const input = bodyOf(request);
          const session = await attendance.createSession(
            input,
            principalOf(request),
            auditContextOf(request)
          );
          sendCreated(response, session);
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/attendance/sessions/:id",
    deps.authenticate,
    deps.requirePermission("attendance:read:any"),
    validateParams(sessionIdParamSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          sendSuccess(response, await attendance.getSession(id, principalOf(request)));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.put(
    "/attendance/sessions/:id/records",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("attendance:record:write"),
    deps.idempotency,
    validateParams(sessionIdParamSchema),
    validateBody(saveAttendanceRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const input = bodyOf(request);
          const detail = await attendance.saveRoster(
            id,
            input,
            principalOf(request),
            auditContextOf(request)
          );
          sendSuccess(response, detail);
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/attendance/records",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("attendance:record:write"),
    deps.idempotency,
    validateBody(saveAttendanceRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const input = bodyOf(request);
          if (!input.session?.courseOfferingId) {
            throw new AppError(
              "VALIDATION_FAILED",
              "Supply the course offering, date and period when the class has not been created yet",
              { issues: [{ path: "session.courseOfferingId", code: "required", message: "Required" }] }
            );
          }
          const detail = await attendance.saveRoster(
            null,
            input,
            principalOf(request),
            auditContextOf(request)
          );
          sendSuccess(response, detail);
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/attendance/sessions/:id/cancel",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("attendance:session:cancel"),
    validateParams(sessionIdParamSchema),
    validateBody(cancelAttendanceSessionRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const input = bodyOf(request);
          const session = await attendance.cancelSession(
            id,
            input,
            principalOf(request),
            auditContextOf(request)
          );
          sendSuccess(response, session);
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/attendance/sessions/:id/reopen",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("attendance:record:correct"),
    validateParams(sessionIdParamSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const session = await attendance.reopenSession(
            id,
            principalOf(request),
            auditContextOf(request)
          );
          sendSuccess(response, session);
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/attendance/sessions/:id/history",
    deps.authenticate,
    deps.requirePermission("attendance:read:any"),
    validateParams(sessionIdParamSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          sendSuccess(response, await attendance.sessionHistory(id, principalOf(request)));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/attendance/records/:id/correct",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("attendance:record:correct"),
    deps.idempotency,
    validateParams(recordIdParamSchema),
    validateBody(correctAttendanceRecordRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const input = bodyOf(request);
          const record = await attendance.correctRecord(
            id,
            input,
            principalOf(request),
            auditContextOf(request)
          );
          sendSuccess(response, record);
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/attendance/offerings/:id/report",
    deps.authenticate,
    deps.requirePermission("report:read"),
    validateParams(offeringIdParamSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const principal = principalOf(request);
          await attendance.assertOfferingReadable(id, principal);
          sendSuccess(response, await summaries.summariseOffering({ courseOfferingId: id }));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/attendance/offerings/:id/roster",
    deps.authenticate,
    deps.requirePermission("enrolment:read"),
    validateParams(offeringIdParamSchema),
    validateQuery(offeringRosterQuerySchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const query = queryOf(request);
          const principal = principalOf(request);
          await attendance.assertOfferingReadable(id, principal);
          const { createCoursesService: createCoursesService2 } = await Promise.resolve().then(() => (init_courses_service(), courses_service_exports));
          const courses = createCoursesService2(deps);
          sendSuccess(response, await courses.getOfferingRoster(id, principal, query));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/attendance/offerings/:id/export",
    deps.authenticate,
    deps.requirePermission("attendance:export"),
    validateParams(offeringIdParamSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const from = typeof request.query["from"] === "string" ? request.query["from"] : null;
          const to = typeof request.query["to"] === "string" ? request.query["to"] : null;
          const result = await attendance.exportRegister(
            id,
            { from, to },
            principalOf(request),
            auditContextOf(request)
          );
          response.setHeader("Content-Type", "text/csv; charset=utf-8");
          response.setHeader(
            "Content-Disposition",
            `attachment; filename="${result.fileName.replace(/"/g, "")}"`
          );
          response.setHeader("Cache-Control", "no-store");
          response.status(200).send(result.csv);
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/me/attendance/summary",
    deps.authenticate,
    deps.requirePermission("attendance:read:self"),
    (request, response, next) => {
      void (async () => {
        try {
          const principal = principalOf(request);
          const termId = typeof request.query["termId"] === "string" ? request.query["termId"] : null;
          sendSuccess(
            response,
            await summaries.summariseStudent({
              studentUserId: principal.userId,
              termId
            })
          );
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/me/attendance/history",
    deps.authenticate,
    deps.requirePermission("attendance:read:self"),
    validateQuery(attendanceHistoryQuerySchema),
    (request, response, next) => {
      void (async () => {
        try {
          const principal = principalOf(request);
          const query = queryOf(request);
          const result = await summaries.historyForStudent({
            studentUserId: principal.userId,
            courseOfferingId: query.courseOfferingId ?? null,
            termId: query.termId ?? null,
            from: query.from ?? null,
            to: query.to ?? null,
            status: query.status ?? null,
            includeCancelled: query.includeCancelled,
            sortDir: query.sortDir,
            page: query.page,
            pageSize: query.pageSize
          });
          sendPaginated(
            response,
            result.rows,
            buildPaginationMeta(result.page, result.pageSize, result.total)
          );
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/me/attendance/subjects/:id",
    deps.authenticate,
    deps.requirePermission("attendance:read:self"),
    validateParams(offeringIdParamSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const principal = principalOf(request);
          sendSuccess(
            response,
            await summaries.subjectDetail({
              studentUserId: principal.userId,
              offeringId: id
            })
          );
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  return router;
}
var offeringIdParamSchema, sessionIdParamSchema, recordIdParamSchema;
var init_attendance_routes = __esm({
  "src/modules/attendance/attendance.routes.ts"() {
    init_dist();
    init_module_deps();
    init_validate();
    init_respond();
    init_request_context();
    init_app_error();
    init_attendance_service();
    init_attendance_summary_service();
    offeringIdParamSchema = idParamSchema;
    sessionIdParamSchema = idParamSchema;
    recordIdParamSchema = idParamSchema;
  }
});

// src/modules/attendance/index.ts
var attendance_exports = {};
__export(attendance_exports, {
  AttendanceRecordModel: () => AttendanceRecordModel,
  AttendanceSessionModel: () => AttendanceSessionModel,
  createAttendanceRouter: () => createAttendanceRouter,
  createAttendanceService: () => createAttendanceService,
  createAttendanceSummaryService: () => createAttendanceSummaryService
});
var init_attendance = __esm({
  "src/modules/attendance/index.ts"() {
    init_attendance_routes();
    init_attendance_service();
    init_attendance_summary_service();
    init_attendance_session_model();
    init_attendance_record_model();
  }
});
var monitoringStatusSchema;
var init_monitoring_contracts = __esm({
  "src/modules/monitoring/monitoring.contracts.ts"() {
    init_dist2();
    monitoringStatusSchema = z.enum(
      MONITORING_STATUSES
    );
  }
});
function createTimetableRouter(deps) {
  const router = Router();
  const service = createTimetableServiceLocal(deps);
  const monitoring = createMonitoringService(deps);
  const canManage = deps.requirePermission("timetable:manage");
  const canRead = deps.requirePermission("timetable:read");
  router.get(
    "/timetable",
    deps.authenticate,
    canRead,
    validateQuery(timetableQuerySchema),
    handle3(async (req, res) => {
      sendSuccess(res, await service.list(queryOf(req)));
    })
  );
  router.post(
    "/timetable",
    deps.authenticate,
    canManage,
    deps.requireCsrf,
    validateBody(createEntrySchema),
    handle3(async (req, res) => {
      const principal = principalOf(req);
      const created = await service.create(bodyOf(req), principal.userId);
      await deps.audit.record({
        actor: { userId: principal.userId, role: principal.primaryRole },
        action: "timetable.created",
        resourceType: "timetable_entry",
        resourceId: created.id,
        resourceLabel: `${created.courseCode} ${created.period}`,
        changes: [
          {
            field: "slot",
            before: null,
            after: `day ${created.dayOfWeek} ${created.startTime}\u2013${created.endTime} ${created.period}`
          }
        ],
        requestId: req.requestId ?? null
      });
      sendSuccess(res, created, { status: 201 });
    })
  );
  router.patch(
    "/timetable/:id",
    deps.authenticate,
    canManage,
    deps.requireCsrf,
    validateBody(updateEntrySchema),
    handle3(async (req, res) => {
      const principal = principalOf(req);
      const updated = await service.update(
        req.params["id"],
        bodyOf(req),
        principal.userId
      );
      await deps.audit.record({
        actor: { userId: principal.userId, role: principal.primaryRole },
        action: "timetable.updated",
        resourceType: "timetable_entry",
        resourceId: updated.id,
        resourceLabel: `${updated.courseCode} ${updated.period}`,
        reason: bodyOf(req).reason ?? "Timetable changed",
        changes: [
          {
            field: "slot",
            before: null,
            after: `day ${updated.dayOfWeek} ${updated.startTime}\u2013${updated.endTime} ${updated.period}`
          }
        ],
        requestId: req.requestId ?? null
      });
      sendSuccess(res, updated);
    })
  );
  router.post(
    "/timetable/:id/archive",
    deps.authenticate,
    canManage,
    deps.requireCsrf,
    validateBody(cancelSchema),
    handle3(async (req, res) => {
      const principal = principalOf(req);
      await service.archive(
        req.params["id"],
        bodyOf(req).reason,
        principal.userId
      );
      sendSuccess(res, { id: req.params["id"], status: "archived" });
    })
  );
  router.post(
    "/class-occurrences/:id/cancel",
    deps.authenticate,
    canManage,
    deps.requireCsrf,
    validateBody(cancelSchema),
    handle3(async (req, res) => {
      const principal = principalOf(req);
      sendSuccess(
        res,
        await service.cancelOccurrence(
          req.params["id"],
          bodyOf(req).reason,
          principal.userId
        )
      );
    })
  );
  router.post(
    "/class-occurrences/:id/reschedule",
    deps.authenticate,
    canManage,
    deps.requireCsrf,
    validateBody(rescheduleSchema),
    handle3(async (req, res) => {
      const principal = principalOf(req);
      sendSuccess(
        res,
        await service.rescheduleOccurrence(
          req.params["id"],
          bodyOf(req),
          principal.userId
        )
      );
    })
  );
  router.get(
    "/academic-calendar",
    deps.authenticate,
    canRead,
    handle3(async (req, res) => {
      const from = String(req.query["from"] ?? (/* @__PURE__ */ new Date()).toISOString().slice(0, 10));
      const to = String(req.query["to"] ?? from);
      sendSuccess(res, await service.listCalendar({ from, to }));
    })
  );
  router.post(
    "/academic-calendar",
    deps.authenticate,
    canManage,
    deps.requireCsrf,
    validateBody(calendarSchema),
    handle3(async (req, res) => {
      const principal = principalOf(req);
      sendSuccess(res, await service.upsertCalendar(bodyOf(req), principal.userId), {
        status: 201
      });
    })
  );
  router.delete(
    "/academic-calendar/:id",
    deps.authenticate,
    canManage,
    deps.requireCsrf,
    handle3(async (req, res) => {
      await service.deleteCalendar(req.params["id"]);
      sendSuccess(res, { id: req.params["id"] });
    })
  );
  router.get(
    "/faculty/monitoring",
    deps.authenticate,
    deps.requirePermission("timetable:read"),
    validateQuery(dateRangeSchema),
    handle3(async (req, res) => {
      const principal = principalOf(req);
      const query = queryOf(req);
      const today = (/* @__PURE__ */ new Date()).toISOString().slice(0, 10);
      const from = query.from ?? today;
      const to = query.to ?? from;
      sendSuccess(
        res,
        await monitoring.facultySummary(principal.userId, {
          from,
          to,
          ...query.status ? { status: query.status } : {},
          ...query.courseOfferingId ? { courseOfferingId: query.courseOfferingId } : {},
          ...query.sectionId ? { sectionId: query.sectionId } : {}
        })
      );
    })
  );
  router.post(
    "/admin/monitoring/run",
    deps.authenticate,
    deps.requirePermission("timetable:manage"),
    deps.requireCsrf,
    handle3(async (_req, res) => {
      sendSuccess(res, await monitoring.run());
    })
  );
  router.post(
    "/admin/monitoring/generate-occurrences",
    deps.authenticate,
    deps.requirePermission("timetable:manage"),
    deps.requireCsrf,
    handle3(async (_req, res) => {
      const settings = await deps.settings.get();
      sendSuccess(res, await service.generateOccurrences(settings.reminders.occurrenceHorizonDays));
    })
  );
  return router;
}
function createTimetableServiceLocal(deps) {
  return createTimetableService(deps);
}
var handle3, dateRangeSchema, timetableQuerySchema, createEntrySchema, updateEntrySchema, cancelSchema, rescheduleSchema, calendarSchema;
var init_monitoring_routes = __esm({
  "src/modules/monitoring/monitoring.routes.ts"() {
    init_monitoring_contracts();
    init_respond();
    init_validate();
    init_module_deps();
    init_monitoring_service();
    init_timetable_service();
    handle3 = (fn) => (req, res, next) => {
      fn(req, res).catch(next);
    };
    dateRangeSchema = z.object({
      from: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
      to: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
      status: monitoringStatusSchema.optional(),
      courseOfferingId: z.string().regex(/^[a-f\d]{24}$/i).optional(),
      sectionId: z.string().regex(/^[a-f\d]{24}$/i).optional()
    }).strict();
    timetableQuerySchema = z.object({
      termId: z.string().regex(/^[a-f\d]{24}$/i).optional(),
      sectionId: z.string().regex(/^[a-f\d]{24}$/i).optional(),
      facultyUserId: z.string().regex(/^[a-f\d]{24}$/i).optional()
    }).strict();
    createEntrySchema = z.object({
      courseOfferingId: z.string().regex(/^[a-f\d]{24}$/i, "Choose a course offering"),
      dayOfWeek: z.number().int().min(0).max(6),
      startTime: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/),
      endTime: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/),
      period: z.string().trim().min(1).max(12),
      effectiveFrom: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
      effectiveTo: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
      room: z.string().trim().max(60).nullable().optional(),
      facultyUserId: z.string().regex(/^[a-f\d]{24}$/i).nullable().optional()
    }).strict();
    updateEntrySchema = createEntrySchema.partial().extend({ reason: z.string().trim().max(500).optional() }).strict();
    cancelSchema = z.object({ reason: z.string().trim().min(3).max(500) }).strict();
    rescheduleSchema = z.object({
      date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
      startTime: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/),
      endTime: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/),
      period: z.string().trim().min(1).max(12),
      reason: z.string().trim().min(3).max(500)
    }).strict();
    calendarSchema = z.object({
      date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
      name: z.string().trim().min(2).max(160),
      kind: z.enum(["holiday", "non_working", "exam", "event"]),
      scope: z.enum(["institution", "department", "programme"]),
      scopeRefId: z.string().regex(/^[a-f\d]{24}$/i).nullable().optional(),
      suspendsClasses: z.boolean(),
      note: z.string().trim().max(500).nullable().optional()
    }).strict();
  }
});
var PASSWORD_RESET_TOKEN_TTL_MINUTES, passwordResetTokenSchema, PasswordResetTokenModel;
var init_password_reset_token_model = __esm({
  "src/modules/users/password-reset-token.model.ts"() {
    init_schema_conventions();
    PASSWORD_RESET_TOKEN_TTL_MINUTES = 30;
    passwordResetTokenSchema = new Schema(
      {
        userId: { type: "ObjectId", ref: "User", required: true },
        tokenHash: { type: String, required: true, maxlength: 64 },
        expiresAt: { type: Date, required: true },
        usedAt: { type: Date, default: null },
        requestedIp: { type: String, default: null, maxlength: 64 }
      },
      baseSchemaOptions
    );
    passwordResetTokenSchema.index({ tokenHash: 1 }, { unique: true, name: "uniq_token_hash" });
    passwordResetTokenSchema.index({ userId: 1, usedAt: 1 }, { name: "user_used" });
    passwordResetTokenSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0, name: "ttl_expires_at" });
    PasswordResetTokenModel = model(
      "PasswordResetToken",
      passwordResetTokenSchema,
      COLLECTIONS.passwordResetTokens
    );
  }
});
function createAuthService(deps, opts) {
  const hasher = opts.passwordHasher;
  const settings = opts.settings ?? deps.settings;
  const users = opts.users ?? createUsersService(
    { ...deps, settings },
    { passwordHasher: hasher }
  );
  const dummyDigest = hasher.hash(TIMING_EQUALISATION_PLAINTEXT);
  function invalidCredentials() {
    return new AppError(
      "INVALID_CREDENTIALS",
      "The email address or password you entered is not correct"
    );
  }
  function resolvePermissionsFor(user, bundle) {
    return resolvePermissions(user.primaryRole, bundle, {
      granted: user.permissionOverrides?.granted ?? [],
      revoked: user.permissionOverrides?.revoked ?? []
    });
  }
  async function login(input, context) {
    const security = (await settings.get()).security;
    const lookup = await users.findByIdentifier(input.identifier);
    if (!lookup) {
      await hasher.verify(await dummyDigest, input.password);
      await deps.audit.recordStandalone({
        action: "auth.login_failed",
        resourceType: "User",
        resourceId: null,
        actor: null,
        reason: "Unknown identifier",
        ipAddress: context.ip,
        userAgent: context.userAgent,
        requestId: context.requestId ?? null
      });
      throw invalidCredentials();
    }
    const { user, studentProfile, facultyProfile } = lookup;
    if (user.lockedUntil && user.lockedUntil.getTime() > Date.now()) {
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil((user.lockedUntil.getTime() - Date.now()) / 1e3)
      );
      throw new AppError(
        "ACCOUNT_LOCKED",
        "This account is temporarily locked after too many failed sign-in attempts",
        { details: { retryAfterSeconds } }
      );
    }
    if (user.status === "suspended") {
      throw new AppError(
        "ACCOUNT_SUSPENDED",
        user.statusReason?.trim() ? `This account is suspended: ${user.statusReason}` : "This account is suspended. Contact the registrar's office."
      );
    }
    if (user.status === "invited") {
      throw new AppError(
        "ACCOUNT_NOT_ACTIVE",
        "This account has not been set up yet. Complete your account setup using the invitation you were sent."
      );
    }
    let verified = false;
    if (user.passwordHash) {
      verified = await hasher.verify(user.passwordHash, input.password);
    } else {
      await hasher.verify(await dummyDigest, input.password);
    }
    if (!verified) {
      await recordFailedAttempt(user._id, security);
      await deps.audit.recordStandalone({
        action: "auth.login_failed",
        resourceType: "User",
        resourceId: String(user._id),
        resourceLabel: user.email,
        actor: { userId: String(user._id), role: user.primaryRole, name: user.name },
        reason: "Incorrect password",
        ipAddress: context.ip,
        userAgent: context.userAgent,
        requestId: context.requestId ?? null
      });
      throw invalidCredentials();
    }
    const now = /* @__PURE__ */ new Date();
    const unlocking = user.status === "locked";
    const rehashed = user.passwordHash ? hasher.needsRehash(user.passwordHash) : false;
    const updates = {
      failedLoginAttempts: 0,
      lockedUntil: null,
      lastLoginAt: now,
      lastLoginIp: context.ip
    };
    if (unlocking) {
      updates["status"] = "active";
      updates["statusReason"] = null;
    }
    if (rehashed) {
      updates["passwordHash"] = await hasher.hash(input.password);
    }
    await AccountsModel.updateOne({ _id: user._id }, { $set: updates });
    const roleBundle = await settings.rolePermissions(user.primaryRole);
    const permissions = resolvePermissionsFor(user, roleBundle);
    const ttlSeconds = input.rememberMe ? security.rememberMeTimeoutDays * 24 * 60 * 60 : security.idleTimeoutMinutes * 60;
    const session = await deps.sessions.create({
      userId: String(user._id),
      roles: user.roles,
      primaryRole: user.primaryRole,
      permissions,
      tokenVersion: user.tokenVersion,
      csrfSecret: generateOpaqueToken(32),
      ttlSeconds,
      ipAddress: context.ip,
      userAgent: context.userAgent,
      rememberMe: input.rememberMe
    });
    await deps.audit.recordStandalone({
      action: "auth.login_succeeded",
      resourceType: "User",
      resourceId: String(user._id),
      resourceLabel: user.email,
      actor: { userId: String(user._id), role: user.primaryRole, name: user.name },
      ipAddress: context.ip,
      userAgent: context.userAgent,
      requestId: context.requestId ?? null
    });
    user.set({
      failedLoginAttempts: 0,
      lockedUntil: null,
      lastLoginAt: now,
      lastLoginIp: context.ip,
      ...unlocking ? { status: "active", statusReason: null } : {}
    });
    return {
      session,
      principal: { user, studentProfile, facultyProfile, permissions },
      csrfToken: deriveCsrfToken(deps.env.SESSION_SECRET, session.id)
    };
  }
  async function recordFailedAttempt(userId, security) {
    const updated = await AccountsModel.findOneAndUpdate(
      { _id: userId },
      { $inc: { failedLoginAttempts: 1 } },
      { new: true }
    );
    const attempts = updated?.failedLoginAttempts ?? 1;
    if (attempts >= security.maxFailedLoginAttempts) {
      await AccountsModel.updateOne(
        { _id: userId },
        {
          $set: {
            status: "locked",
            lockedUntil: new Date(Date.now() + security.lockoutMinutes * 60 * 1e3)
          }
        }
      );
    }
  }
  async function logout(sessionId, context) {
    const record = await deps.sessions.get(sessionId);
    if (!record) return;
    await deps.sessions.destroy(sessionId);
    await deps.audit.recordStandalone({
      action: "auth.logout",
      resourceType: "User",
      resourceId: record.userId,
      actor: { userId: record.userId, role: record.primaryRole },
      ipAddress: context?.ip ?? null,
      userAgent: context?.userAgent ?? null,
      requestId: context?.requestId ?? null
    });
  }
  async function revokeAllSessions(userId, reason) {
    const revoked = await deps.sessions.destroyAllForUser(userId);
    await deps.audit.recordStandalone({
      action: "auth.session_revoked",
      resourceType: "User",
      resourceId: userId,
      actor: { userId },
      reason: reason ?? "All sessions revoked by the account holder"
    });
    return revoked;
  }
  async function changePassword(userId, currentPassword, newPassword, sessionId, context) {
    if (!Types.ObjectId.isValid(userId)) throw sessionExpired();
    const user = await AccountsModel.findById(userId).select("+passwordHash");
    if (!user) throw sessionExpired();
    if (!user.passwordHash || !await hasher.verify(user.passwordHash, currentPassword)) {
      throw validationError("Your current password is not correct", [
        {
          path: "currentPassword",
          code: "invalid",
          message: "This is not the account's current password"
        }
      ]);
    }
    const passwordHash = await hasher.hash(newPassword);
    const updated = await AccountsModel.findByIdAndUpdate(
      user._id,
      {
        $set: {
          passwordHash,
          passwordChangedAt: /* @__PURE__ */ new Date(),
          mustChangePassword: false,
          updatedBy: user._id
        },
        $inc: { tokenVersion: 1 }
      },
      { new: true, runValidators: true }
    );
    if (!updated) throw referentialIntegrity("The account disappeared during the password change");
    await deps.sessions.destroyAllForUser(userId);
    await deps.sessions.destroy(sessionId);
    const security = (await settings.get()).security;
    const roleBundle = await settings.rolePermissions(updated.primaryRole);
    const session = await deps.sessions.create({
      userId: String(updated._id),
      roles: updated.roles,
      primaryRole: updated.primaryRole,
      permissions: resolvePermissionsFor(updated, roleBundle),
      tokenVersion: updated.tokenVersion,
      csrfSecret: generateOpaqueToken(32),
      ttlSeconds: security.idleTimeoutMinutes * 60,
      ipAddress: context?.ip ?? null,
      userAgent: context?.userAgent ?? null,
      rememberMe: false
    });
    await deps.audit.recordStandalone({
      action: "auth.password_changed",
      resourceType: "User",
      resourceId: String(updated._id),
      resourceLabel: updated.email,
      actor: { userId, role: updated.primaryRole, name: updated.name },
      ipAddress: context?.ip ?? null,
      userAgent: context?.userAgent ?? null,
      requestId: context?.requestId ?? null
    });
    const principal = await users.loadPrincipal(String(updated._id));
    if (!principal) throw referentialIntegrity("The account disappeared during the password change");
    return {
      session,
      principal,
      csrfToken: deriveCsrfToken(deps.env.SESSION_SECRET, session.id)
    };
  }
  async function requestPasswordReset(email, context) {
    const user = await users.findByEmail(email);
    if (!user) {
      return { accepted: true, message: GENERIC_RESET_MESSAGE, deliveryToken: null };
    }
    const token = generateOpaqueToken(32);
    const now = /* @__PURE__ */ new Date();
    await PasswordResetTokenModel.updateMany(
      { userId: user._id, usedAt: null },
      { $set: { usedAt: now } }
    );
    await PasswordResetTokenModel.create({
      userId: user._id,
      tokenHash: sha256Hex(token),
      expiresAt: new Date(now.getTime() + PASSWORD_RESET_TOKEN_TTL_MINUTES * 60 * 1e3),
      usedAt: null,
      requestedIp: context?.ip ?? null
    });
    await deps.audit.recordStandalone({
      action: "auth.password_reset_requested",
      resourceType: "User",
      resourceId: String(user._id),
      resourceLabel: user.email,
      actor: { userId: String(user._id) },
      ipAddress: context?.ip ?? null,
      userAgent: context?.userAgent ?? null,
      requestId: context?.requestId ?? null
    });
    return { accepted: true, message: GENERIC_RESET_MESSAGE, deliveryToken: token };
  }
  async function completePasswordReset(token, newPassword, context) {
    const now = /* @__PURE__ */ new Date();
    const record = await PasswordResetTokenModel.findOneAndUpdate(
      { tokenHash: sha256Hex(token), usedAt: null, expiresAt: { $gt: now } },
      { $set: { usedAt: now } },
      { new: true }
    );
    if (!record) {
      throw new AppError(
        "VALIDATION_FAILED",
        "This password reset link is invalid or has expired. Request a new one.",
        { status: 400 }
      );
    }
    const passwordHash = await hasher.hash(newPassword);
    const user = await AccountsModel.findById(record.userId);
    if (!user) {
      throw notFound("Password reset link");
    }
    const nextStatus = user.status === "suspended" ? "suspended" : "active";
    await AccountsModel.updateOne(
      { _id: user._id },
      {
        $set: {
          passwordHash,
          passwordChangedAt: now,
          mustChangePassword: false,
          status: nextStatus,
          statusReason: nextStatus === "active" ? null : user.statusReason,
          failedLoginAttempts: 0,
          lockedUntil: null
        },
        $inc: { tokenVersion: 1 }
      }
    );
    await deps.sessions.destroyAllForUser(String(user._id));
    await deps.audit.recordStandalone({
      action: "auth.password_reset_completed",
      resourceType: "User",
      resourceId: String(user._id),
      resourceLabel: user.email,
      actor: { userId: String(user._id) },
      ipAddress: context?.ip ?? null,
      userAgent: context?.userAgent ?? null,
      requestId: context?.requestId ?? null
    });
    return { userId: String(user._id) };
  }
  async function getSession(sessionId) {
    const session = await deps.sessions.get(sessionId);
    if (!session) throw sessionExpired();
    const principal = await users.loadPrincipal(session.userId);
    if (!principal || principal.user.status !== "active" || principal.user.tokenVersion !== session.tokenVersion) {
      await deps.sessions.destroy(sessionId);
      throw sessionExpired();
    }
    return { session, principal };
  }
  return {
    login,
    logout,
    revokeAllSessions,
    changePassword,
    requestPasswordReset,
    completePasswordReset,
    getSession
  };
}
var TIMING_EQUALISATION_PLAINTEXT, GENERIC_RESET_MESSAGE;
var init_auth_service = __esm({
  "src/modules/auth/auth.service.ts"() {
    init_dist();
    init_tokens();
    init_app_error();
    init_password_reset_token_model();
    init_users_service();
    TIMING_EQUALISATION_PLAINTEXT = "ams-timing-equalisation-placeholder";
    GENERIC_RESET_MESSAGE = "If an account exists for that address, a password reset link has been sent.";
  }
});
function createAuthRouter(deps, opts) {
  const router = Router();
  const users = createUsersService(deps, { passwordHasher: opts.passwordHasher });
  const auth = opts.authService ?? createAuthService(deps, { passwordHasher: opts.passwordHasher, settings: deps.settings, users });
  const loginPerAccount = {
    name: "login-account",
    windowSeconds: 900,
    max: deps.env.RATE_LIMIT_LOGIN_ATTEMPTS
  };
  const loginPerIp = {
    name: "login-ip",
    windowSeconds: 900,
    max: deps.env.RATE_LIMIT_LOGIN_ATTEMPTS * 5
  };
  const requestContextOf = (request) => ({
    ip: typeof request.ip === "string" ? request.ip : null,
    userAgent: typeof request.headers["user-agent"] === "string" ? request.headers["user-agent"] : null
  });
  router.post(
    "/auth/login",
    deps.rateLimiter.middleware(loginPerIp, byIp),
    deps.rateLimiter.middleware(loginPerAccount, byAccountAndIp),
    validateBody(loginRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const input = bodyOf(request);
          const result = await auth.login(input, requestContextOf(request));
          setSessionCookies(response, deps.env, result.session, result.csrfToken);
          sendSuccess(
            response,
            buildSessionResponse(result.principal, result.session, result.csrfToken)
          );
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/auth/logout",
    deps.optionalAuth,
    (request, response, next) => {
      void (async () => {
        try {
          const sessionId = request.auth?.sessionId;
          if (sessionId) await auth.logout(sessionId, requestContextOf(request));
          clearSessionCookies(response, deps.env);
          sendSuccess(response, { success: true });
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get("/auth/session", deps.authenticate, (request, response, next) => {
    void (async () => {
      try {
        const principal = requirePrincipal(request);
        const { session } = await auth.getSession(principal.sessionId);
        const snapshot = await users.loadPrincipal(principal.userId);
        if (!snapshot) {
          clearSessionCookies(response, deps.env);
          throw scopeDenied();
        }
        sendSuccess(
          response,
          buildSessionResponse(
            snapshot,
            session,
            deriveCsrfToken(deps.env.SESSION_SECRET, principal.sessionId)
          )
        );
      } catch (error) {
        next(error);
      }
    })();
  });
  router.post(
    "/auth/password/change",
    deps.authenticate,
    deps.requireCsrf,
    validateBody(changePasswordRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const principal = requirePrincipal(request);
          const input = bodyOf(request);
          const result = await auth.changePassword(
            principal.userId,
            input.currentPassword,
            input.newPassword,
            principal.sessionId,
            requestContextOf(request)
          );
          setSessionCookies(response, deps.env, result.session, result.csrfToken);
          sendSuccess(
            response,
            buildSessionResponse(result.principal, result.session, result.csrfToken)
          );
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/auth/password/forgot",
    deps.rateLimiter.middleware(
      { name: "password-forgot", windowSeconds: 3600, max: 5 },
      byIp
    ),
    validateBody(forgotPasswordRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { email } = bodyOf(request);
          const result = await auth.requestPasswordReset(email, requestContextOf(request));
          sendSuccess(response, { accepted: true, message: result.message });
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/auth/password/reset",
    deps.rateLimiter.middleware({ name: "password-reset", windowSeconds: 3600, max: 10 }, byIp),
    validateBody(resetPasswordRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const input = bodyOf(request);
          await auth.completePasswordReset(
            input.token,
            input.newPassword,
            requestContextOf(request)
          );
          clearSessionCookies(response, deps.env);
          sendSuccess(response, { success: true });
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post("/auth/sessions/revoke-all", deps.authenticate, deps.requireCsrf, (request, response, next) => {
    void (async () => {
      try {
        const principal = requirePrincipal(request);
        const revoked = await auth.revokeAllSessions(principal.userId, "Signed out of all devices");
        clearSessionCookies(response, deps.env);
        sendSuccess(response, { revoked });
      } catch (error) {
        next(error);
      }
    })();
  });
  router.get("/me", deps.authenticate, (request, response, next) => {
    void (async () => {
      try {
        const principal = requirePrincipal(request);
        const snapshot = await users.loadPrincipal(principal.userId);
        if (!snapshot) throw scopeDenied();
        const account = await users.findById(principal.userId);
        if (!account) throw scopeDenied();
        const { toAccountDto: toAccountDto2 } = await Promise.resolve().then(() => (init_user_serialiser(), user_serialiser_exports));
        sendSuccess(
          response,
          toAccountDto2(snapshot.user, {
            studentProfile: snapshot.studentProfile,
            facultyProfile: snapshot.facultyProfile,
            permissions: snapshot.permissions
          })
        );
      } catch (error) {
        next(error);
      }
    })();
  });
  router.patch(
    "/me",
    deps.authenticate,
    deps.requireCsrf,
    validateBody(updateOwnProfileRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const principal = requirePrincipal(request);
          const input = bodyOf(request);
          await users.updateOwnProfile(principal.userId, input);
          const snapshot = await users.loadPrincipal(principal.userId);
          if (!snapshot) throw scopeDenied();
          const { toAccountDto: toAccountDto2 } = await Promise.resolve().then(() => (init_user_serialiser(), user_serialiser_exports));
          sendSuccess(
            response,
            toAccountDto2(snapshot.user, {
              studentProfile: snapshot.studentProfile,
              facultyProfile: snapshot.facultyProfile,
              permissions: snapshot.permissions
            })
          );
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/me/email",
    deps.authenticate,
    deps.requireCsrf,
    validateBody(changeEmailRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const principal = requirePrincipal(request);
          const input = bodyOf(request);
          await users.changeOwnEmail(principal.userId, input);
          sendSuccess(response, { email: input.email });
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get("/me/sessions", deps.authenticate, (request, response, next) => {
    void (async () => {
      try {
        const principal = requirePrincipal(request);
        const sessions = await deps.sessions.listForUser(principal.userId);
        const items = sessions.sort((a, b) => b.lastSeenAt - a.lastSeenAt).map((session) => ({
          id: session.id,
          createdAt: requireIso(session.createdAt),
          lastSeenAt: requireIso(session.lastSeenAt),
          expiresAt: requireIso(session.expiresAt),
          ipAddress: session.ipAddress,
          userAgent: session.userAgent,
          current: session.id === principal.sessionId
        }));
        sendSuccess(response, items);
      } catch (error) {
        next(error);
      }
    })();
  });
  router.delete(
    "/me/sessions/:id",
    deps.authenticate,
    deps.requireCsrf,
    validateParams(idParamSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const principal = requirePrincipal(request);
          const { id } = request.validated?.params;
          const owned = await deps.sessions.listForUser(principal.userId);
          if (!owned.some((session) => session.id === id)) throw scopeDenied("Session not found");
          await deps.sessions.destroy(id);
          sendCreated(response, { revoked: 1 });
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  return router;
}
var init_auth_routes = __esm({
  "src/modules/auth/auth.routes.ts"() {
    init_dist();
    init_validate();
    init_respond();
    init_authorization_middleware();
    init_rate_limit();
    init_tokens();
    init_serialisation();
    init_app_error();
    init_session_middleware();
    init_auth_service();
    init_users_service();
  }
});

// src/modules/auth/index.ts
var init_auth = __esm({
  "src/modules/auth/index.ts"() {
    init_auth_routes();
    init_auth_service();
    init_session_middleware();
    init_authorization_middleware();
    init_csrf_middleware();
  }
});
function createCoursesRouter(deps) {
  const router = Router();
  const service = createCoursesService(deps);
  router.get(
    "/courses",
    deps.authenticate,
    deps.requirePermission("course:read"),
    validateQuery(listCoursesQuerySchema),
    handle4(async (req, res) => {
      const query = queryOf(req);
      const result = await service.listCourses(query);
      sendPaginated(
        res,
        result.items,
        buildPaginationMeta(query.page, query.pageSize, result.total)
      );
    })
  );
  router.post(
    "/courses",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("course:manage"),
    validateBody(createCourseRequestSchema),
    handle4(async (req, res) => {
      const created = await service.createCourse(
        bodyOf(req),
        principalOf(req).userId
      );
      sendCreated(res, created);
    })
  );
  router.get(
    "/courses/:id",
    deps.authenticate,
    deps.requirePermission("course:read"),
    validateParams(idParamSchema),
    handle4(async (req, res) => {
      const { id } = paramsOf(req);
      sendSuccess(res, await service.getCourse(id));
    })
  );
  router.patch(
    "/courses/:id",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("course:manage"),
    validateParams(idParamSchema),
    validateBody(updateCourseBodySchema),
    handle4(async (req, res) => {
      const { id } = paramsOf(req);
      const updated = await service.updateCourse(
        id,
        bodyOf(req),
        principalOf(req).userId
      );
      sendSuccess(res, updated);
    })
  );
  router.post(
    "/courses/:id/archive",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("course:manage"),
    validateParams(idParamSchema),
    validateBody(archiveRequestSchema2),
    handle4(async (req, res) => {
      const { id } = paramsOf(req);
      const { reason } = bodyOf(req);
      sendSuccess(res, await service.archiveCourse(id, reason, principalOf(req).userId));
    })
  );
  router.get(
    "/course-offerings",
    deps.authenticate,
    deps.requirePermission("offering:read"),
    validateQuery(listCourseOfferingsQuerySchema),
    handle4(async (req, res) => {
      const query = queryOf(req);
      const result = await service.listOfferings(query, principalOf(req));
      sendPaginated(
        res,
        result.items,
        buildPaginationMeta(query.page, query.pageSize, result.total)
      );
    })
  );
  router.post(
    "/course-offerings",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("offering:manage"),
    validateBody(createCourseOfferingRequestSchema),
    handle4(async (req, res) => {
      const created = await service.createOffering(
        bodyOf(req),
        principalOf(req).userId
      );
      sendCreated(res, created);
    })
  );
  router.get(
    "/course-offerings/:id",
    deps.authenticate,
    deps.requirePermission("offering:read"),
    validateParams(idParamSchema),
    handle4(async (req, res) => {
      const { id } = paramsOf(req);
      sendSuccess(res, await service.getOffering(id));
    })
  );
  router.patch(
    "/course-offerings/:id",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("offering:manage"),
    validateParams(idParamSchema),
    validateBody(updateCourseOfferingRequestSchema),
    handle4(async (req, res) => {
      const { id } = paramsOf(req);
      const updated = await service.updateOffering(
        id,
        bodyOf(req),
        principalOf(req).userId
      );
      sendSuccess(res, updated);
    })
  );
  router.post(
    "/course-offerings/:id/archive",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("offering:manage"),
    validateParams(idParamSchema),
    validateBody(archiveRequestSchema2),
    handle4(async (req, res) => {
      const { id } = paramsOf(req);
      const { reason } = bodyOf(req);
      sendSuccess(res, await service.archiveOffering(id, reason, principalOf(req).userId));
    })
  );
  router.get(
    "/course-offerings/:id/roster",
    deps.authenticate,
    deps.requirePermission("offering:read"),
    validateParams(idParamSchema),
    validateQuery(offeringRosterQuerySchema),
    handle4(async (req, res) => {
      const { id } = paramsOf(req);
      const query = queryOf(req);
      const roster = await service.getOfferingRoster(id, principalOf(req), {
        includeDropped: query.includeDropped,
        ...query.search ? { search: query.search } : {}
      });
      sendSuccess(res, roster);
    })
  );
  return router;
}
var archiveRequestSchema2, updateCourseBodySchema, handle4;
var init_courses_routes = __esm({
  "src/modules/courses/courses.routes.ts"() {
    init_dist();
    init_respond();
    init_validate();
    init_module_deps();
    init_courses_service();
    archiveRequestSchema2 = z.object({ reason: reasonSchema });
    updateCourseBodySchema = createCourseRequestSchema.omit({ courseType: true }).partial().extend({ courseType: courseTypeSchema.optional() });
    handle4 = (fn) => (req, res, next) => {
      fn(req, res).catch(next);
    };
  }
});

// src/modules/courses/index.ts
var courses_exports = {};
__export(courses_exports, {
  CourseModel: () => CourseModel,
  CourseOfferingModel: () => CourseOfferingModel,
  createCoursesRouter: () => createCoursesRouter,
  createCoursesService: () => createCoursesService,
  loadActiveFacultyProfile: () => loadActiveFacultyProfile,
  resolveEffectiveSchemeForOffering: () => resolveEffectiveSchemeForOffering,
  serialiseCourse: () => serialiseCourse,
  serialiseCourseOffering: () => serialiseCourseOffering
});
var init_courses = __esm({
  "src/modules/courses/index.ts"() {
    init_courses_service();
    init_courses_routes();
    init_course_model();
    init_course_offering_model();
    init_courses_serialiser();
  }
});
function withSession3(session, options) {
  return session ? { ...options, session } : options;
}
function createEnrolmentsService(deps) {
  const { logger: logger2, mongo } = deps;
  const offeringKey = (offeringId, studentUserId) => `${offeringId}:${studentUserId}`;
  function invalidationPlan(offeringIds, studentUserIds) {
    const domains = [];
    for (const offeringId of offeringIds) {
      domains.push(
        { group: CACHE_GROUPS.attendance, domain: attendanceDomains.reportForOffering(offeringId) },
        { group: CACHE_GROUPS.attendance, domain: attendanceDomains.sessionsForOffering(offeringId) },
        { group: CACHE_GROUPS.assessments, domain: assessmentDomains.listForOffering(offeringId) },
        { group: CACHE_GROUPS.users, domain: userDomains.roster(offeringId) }
      );
    }
    for (const studentUserId of studentUserIds) {
      domains.push({ group: CACHE_GROUPS.dashboards, domain: dashboardDomains.student(studentUserId) });
    }
    return {
      groups: [CACHE_GROUPS.attendance, CACHE_GROUPS.assessments, CACHE_GROUPS.academicStructure],
      domains
    };
  }
  async function resolveTargets(input, offeringSectionId, skipped) {
    if (input.enrollWholeSection) {
      const profiles2 = await StudentProfileModel.find({ sectionId: offeringSectionId, status: "active" }).select("userId sectionId programmeId batchId").lean();
      return profiles2.map((profile) => ({
        userId: profile.userId,
        sectionId: profile.sectionId,
        programmeId: profile.programmeId,
        batchId: profile.batchId
      }));
    }
    const requested = [...new Set(input.studentUserIds ?? [])];
    const profiles = await StudentProfileModel.find({
      userId: { $in: requested.map((id) => new Types.ObjectId(id)) },
      status: "active"
    }).select("userId sectionId programmeId batchId").lean();
    const byUser = /* @__PURE__ */ new Map();
    for (const profile of profiles) {
      byUser.set(toId(profile.userId), {
        userId: profile.userId,
        sectionId: profile.sectionId,
        programmeId: profile.programmeId,
        batchId: profile.batchId
      });
    }
    const targets = [];
    for (const id of requested) {
      const placement = byUser.get(id);
      if (!placement) {
        skipped.push({ studentUserId: id, reason: "No active student profile was found for this account" });
        continue;
      }
      targets.push(placement);
    }
    return targets;
  }
  async function enrol(input, actorUserId) {
    const result = await withTransaction(
      mongo,
      async (session) => {
        const offering = await CourseOfferingModel.findById(input.courseOfferingId).select("sectionId termId programmeId batchId status").lean();
        if (!offering) throw referentialIntegrity("The selected course offering does not exist");
        if (offering.status !== "active") {
          throw referentialIntegrity("The selected course offering has been archived");
        }
        const skipped = [];
        const targets = await resolveTargets(input, offering.sectionId, skipped);
        const now = /* @__PURE__ */ new Date();
        const documents = targets.map((placement) => ({
          courseOfferingId: offering._id,
          studentUserId: placement.userId,
          sectionId: placement.sectionId,
          termId: offering.termId,
          programmeId: placement.programmeId,
          batchId: placement.batchId,
          status: "active",
          enrolledAt: now,
          enrolledBy: actorUserId ? new Types.ObjectId(actorUserId) : null
        }));
        let created = 0;
        let alreadyEnrolled = 0;
        if (documents.length > 0) {
          try {
            const inserted = await EnrolmentModel.insertMany(
              documents,
              withSession3(session, { ordered: false })
            );
            created = inserted.length;
          } catch (error) {
            const bulk = error;
            if (!bulk.writeErrors) throw error;
            for (const writeError of bulk.writeErrors) {
              const index = writeError.index ?? writeError.err?.index ?? -1;
              const code = writeError.code ?? writeError.err?.code;
              if (code === 11e3 || code === 11001) {
                alreadyEnrolled += 1;
                continue;
              }
              const studentUserId = index >= 0 ? toId(documents[index]?.studentUserId) : "";
              skipped.push({
                studentUserId,
                reason: writeError.errmsg ?? writeError.err?.errmsg ?? "The enrolment could not be created"
              });
            }
            created = bulk.result?.insertedCount ?? bulk.insertedDocs?.length ?? Math.max(0, documents.length - bulk.writeErrors.length);
          }
          if (created > 0) {
            await CourseOfferingModel.updateOne(
              { _id: offering._id },
              { $inc: { enrolledCount: created } },
              withSession3(session, {})
            );
          }
        }
        await deps.audit.record({
          action: "enrolment.created",
          resourceType: "course_offering",
          resourceId: toId(offering._id),
          actor: { userId: actorUserId },
          changes: [
            { field: "created", before: null, after: created },
            { field: "alreadyEnrolled", before: null, after: alreadyEnrolled },
            { field: "skipped", before: null, after: skipped.length }
          ],
          session
        });
        return {
          created,
          alreadyEnrolled,
          skipped,
          total: created + alreadyEnrolled + skipped.length
        };
      },
      { logger: logger2, label: "enrolments.enrol" }
    );
    await deps.cache.invalidate(
      invalidationPlan([input.courseOfferingId], result.skipped.map((entry) => entry.studentUserId))
    );
    return result;
  }
  async function findLockedKeys(enrolments) {
    const locked = /* @__PURE__ */ new Set();
    if (enrolments.length === 0) return locked;
    const offeringIds = [...new Set(enrolments.map((entry) => toId(entry.courseOfferingId)))].map(
      (id) => new Types.ObjectId(id)
    );
    const studentIds = [...new Set(enrolments.map((entry) => toId(entry.studentUserId)))].map(
      (id) => new Types.ObjectId(id)
    );
    const pairMatch = { courseOfferingId: { $in: offeringIds }, studentUserId: { $in: studentIds } };
    const attendance = mongo.connection.collection(COLLECTIONS.attendanceRecords);
    const attendanceRows = await attendance.aggregate([
      { $match: pairMatch },
      { $group: { _id: { offering: "$courseOfferingId", student: "$studentUserId" } } }
    ]).toArray();
    for (const row of attendanceRows) {
      locked.add(offeringKey(toId(row._id.offering), toId(row._id.student)));
    }
    const results = mongo.connection.collection(COLLECTIONS.assessmentResults);
    const resultRows = await results.aggregate([
      { $match: pairMatch },
      {
        $lookup: {
          from: COLLECTIONS.assessmentDefinitions,
          localField: "assessmentId",
          foreignField: "_id",
          as: "definition"
        }
      },
      { $unwind: "$definition" },
      { $match: { "definition.state": "published" } },
      { $group: { _id: { offering: "$courseOfferingId", student: "$studentUserId" } } }
    ]).toArray();
    for (const row of resultRows) {
      locked.add(offeringKey(toId(row._id.offering), toId(row._id.student)));
    }
    return locked;
  }
  async function drop(input, actorUserId) {
    const result = await withTransaction(
      mongo,
      async (session) => {
        const ids = input.enrolmentIds.map((id) => new Types.ObjectId(id));
        const enrolments = await EnrolmentModel.find({ _id: { $in: ids } }).select("courseOfferingId studentUserId status").lean();
        if (enrolments.length === 0) throw notFound("Enrolment", input.enrolmentIds.join(", "));
        const active = enrolments.filter((entry) => entry.status === "active");
        const locked = await findLockedKeys(active);
        const lockedEnrolments = active.filter(
          (entry) => locked.has(offeringKey(toId(entry.courseOfferingId), toId(entry.studentUserId)))
        );
        if (lockedEnrolments.length > 0) {
          throw recordLocked(
            `${lockedEnrolments.length} enrolment(s) cannot be dropped: attendance has been recorded or results for a published assessment already exist. Published academic results cannot be withdrawn \u2014 raise a correction request instead.`,
            {
              enrolmentIds: lockedEnrolments.map((entry) => toId(entry._id)),
              studentUserIds: lockedEnrolments.map((entry) => toId(entry.studentUserId))
            }
          );
        }
        const now = /* @__PURE__ */ new Date();
        const patch = {
          status: "dropped",
          droppedAt: now,
          droppedBy: actorUserId ? new Types.ObjectId(actorUserId) : null,
          dropReason: input.reason
        };
        let dropped = 0;
        if (active.length > 0) {
          const perOffering = /* @__PURE__ */ new Map();
          for (const entry of active) {
            const key = toId(entry.courseOfferingId);
            const list2 = perOffering.get(key) ?? [];
            list2.push(entry._id);
            perOffering.set(key, list2);
          }
          for (const [offeringId, enrolmentIds] of perOffering) {
            const update = await EnrolmentModel.updateMany(
              { _id: { $in: enrolmentIds }, status: "active" },
              { $set: patch },
              withSession3(session, {})
            );
            dropped += update.modifiedCount;
            if (update.modifiedCount > 0) {
              await CourseOfferingModel.updateOne(
                { _id: new Types.ObjectId(offeringId) },
                { $inc: { enrolledCount: -update.modifiedCount } },
                withSession3(session, {})
              );
            }
          }
        }
        if (dropped > 0) {
          await deps.audit.record({
            action: "enrolment.dropped",
            resourceType: "enrolment",
            resourceId: null,
            actor: { userId: actorUserId },
            reason: input.reason,
            changes: [{ field: "dropped", before: null, after: dropped }],
            session
          });
        }
        return {
          dropped,
          unchanged: enrolments.length - dropped,
          offeringIds: [...new Set(enrolments.map((entry) => toId(entry.courseOfferingId)))],
          studentUserIds: [...new Set(enrolments.map((entry) => toId(entry.studentUserId)))]
        };
      },
      { logger: logger2, label: "enrolments.drop" }
    );
    await deps.cache.invalidate(invalidationPlan(result.offeringIds, result.studentUserIds));
    return { dropped: result.dropped, unchanged: result.unchanged };
  }
  function listPipeline(match, skip, limit) {
    const pipeline = [
      { $match: match },
      { $sort: { enrolledAt: -1 } }
    ];
    if (skip > 0) pipeline.push({ $skip: skip });
    if (limit > 0) pipeline.push({ $limit: limit });
    pipeline.push(
      {
        $lookup: {
          from: COLLECTIONS.studentProfiles,
          localField: "studentUserId",
          foreignField: "userId",
          as: "student"
        }
      },
      { $unwind: { path: "$student", preserveNullAndEmptyArrays: true } },
      {
        $lookup: {
          from: COLLECTIONS.sections,
          localField: "sectionId",
          foreignField: "_id",
          as: "studentSection"
        }
      },
      { $unwind: { path: "$studentSection", preserveNullAndEmptyArrays: true } },
      {
        $lookup: {
          from: COLLECTIONS.courseOfferings,
          localField: "courseOfferingId",
          foreignField: "_id",
          as: "offering"
        }
      },
      { $unwind: { path: "$offering", preserveNullAndEmptyArrays: true } },
      {
        $lookup: {
          from: COLLECTIONS.courses,
          localField: "offering.courseId",
          foreignField: "_id",
          as: "course"
        }
      },
      { $unwind: { path: "$course", preserveNullAndEmptyArrays: true } },
      {
        $lookup: {
          from: COLLECTIONS.academicTerms,
          localField: "offering.termId",
          foreignField: "_id",
          as: "term"
        }
      },
      { $unwind: { path: "$term", preserveNullAndEmptyArrays: true } },
      {
        $lookup: {
          from: COLLECTIONS.sections,
          localField: "offering.sectionId",
          foreignField: "_id",
          as: "offeringSection"
        }
      },
      { $unwind: { path: "$offeringSection", preserveNullAndEmptyArrays: true } },
      {
        $lookup: {
          from: COLLECTIONS.users,
          localField: "enrolledBy",
          foreignField: "_id",
          as: "enrolledByUser"
        }
      },
      { $unwind: { path: "$enrolledByUser", preserveNullAndEmptyArrays: true } },
      {
        $project: {
          studentUserId: 1,
          courseOfferingId: 1,
          status: 1,
          enrolledAt: 1,
          droppedAt: 1,
          dropReason: 1,
          createdAt: 1,
          updatedAt: 1,
          enrolledBy: 1,
          enrollmentNumber: "$student.enrollmentNumber",
          studentName: "$student.fullName",
          studentSectionName: "$studentSection.name",
          courseCode: "$course.code",
          courseTitle: "$course.title",
          termName: "$term.name",
          offeringSectionName: "$offeringSection.name",
          enrolledByUser: 1
        }
      }
    );
    return pipeline;
  }
  function serialiseRow(row) {
    const enrolledBy = row.enrolledBy && row.enrolledByUser ? {
      id: toId(row.enrolledBy),
      name: row.enrolledByUser.name ?? "",
      email: row.enrolledByUser.email ?? null,
      photoUrl: row.enrolledByUser.photoUrl ?? null
    } : null;
    return {
      id: toId(row._id),
      student: {
        id: toId(row.studentUserId),
        enrollmentNumber: row.enrollmentNumber ?? "",
        fullName: row.studentName ?? "",
        sectionName: row.studentSectionName ?? null
      },
      offering: {
        id: toId(row.courseOfferingId),
        courseCode: row.courseCode ?? "",
        courseTitle: row.courseTitle ?? "",
        termName: row.termName ?? "",
        sectionName: row.offeringSectionName ?? ""
      },
      status: row.status,
      enrolledAt: requireIso(row.enrolledAt),
      enrolledBy,
      droppedAt: row.droppedAt ? requireIso(row.droppedAt) : null,
      dropReason: row.dropReason ?? null,
      createdAt: requireIso(row.createdAt),
      updatedAt: requireIso(row.updatedAt)
    };
  }
  async function list(query, principal) {
    const match = {};
    if (query.courseOfferingId) match["courseOfferingId"] = new Types.ObjectId(query.courseOfferingId);
    if (query.studentUserId) match["studentUserId"] = new Types.ObjectId(query.studentUserId);
    if (query.programmeId) match["programmeId"] = new Types.ObjectId(query.programmeId);
    if (query.sectionId) match["sectionId"] = new Types.ObjectId(query.sectionId);
    if (query.termId) match["termId"] = new Types.ObjectId(query.termId);
    if (query.status) match["status"] = query.status;
    if (!hasPermission(principal.permissions, "enrolment:manage")) {
      const assignments = await FacultyAssignmentModel.find({
        facultyUserId: new Types.ObjectId(principal.userId),
        isActive: true
      }).select("courseOfferingId").lean();
      const allowed = new Set(assignments.map((row) => toId(row.courseOfferingId)));
      const requested = query.courseOfferingId ? [query.courseOfferingId] : [...allowed];
      match["courseOfferingId"] = {
        $in: requested.filter((id) => allowed.has(id)).map((id) => new Types.ObjectId(id))
      };
    }
    const skip = (query.page - 1) * query.pageSize;
    const [rows, total] = await Promise.all([
      EnrolmentModel.aggregate(listPipeline(match, skip, query.pageSize)),
      EnrolmentModel.countDocuments(match)
    ]);
    return { items: rows.map(serialiseRow), total };
  }
  async function reconcileEnrolledCount(offeringId) {
    const offering = new Types.ObjectId(offeringId);
    const active = await EnrolmentModel.countDocuments({ courseOfferingId: offering, status: "active" });
    await CourseOfferingModel.updateOne(
      { _id: offering },
      { $set: { enrolledCount: active } }
    );
    return active;
  }
  return { enrol, drop, list, reconcileEnrolledCount };
}
var init_enrolments_service = __esm({
  "src/modules/enrolments/enrolments.service.ts"() {
    init_dist();
    init_domains();
    init_schema_conventions();
    init_app_error();
    init_mongo();
    init_serialisation();
    init_course_offering_model();
    init_faculty_assignment_model();
    init_student_profile_model();
    init_enrolment_model();
  }
});
function createEnrolmentsRouter(deps) {
  const router = Router();
  const service = createEnrolmentsService(deps);
  router.get(
    "/enrolments",
    deps.authenticate,
    deps.requirePermission("enrolment:read"),
    validateQuery(listEnrolmentsQuerySchema),
    handle5(async (req, res) => {
      const query = queryOf(req);
      const result = await service.list(query, principalOf(req));
      sendPaginated(
        res,
        result.items,
        buildPaginationMeta(query.page, query.pageSize, result.total)
      );
    })
  );
  router.post(
    "/enrolments",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("enrolment:manage"),
    validateBody(createEnrolmentsRequestSchema),
    handle5(async (req, res) => {
      const result = await service.enrol(
        bodyOf(req),
        principalOf(req).userId
      );
      sendCreated(res, result);
    })
  );
  router.post(
    "/enrolments/drop",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("enrolment:manage"),
    validateBody(dropEnrolmentsRequestSchema),
    handle5(async (req, res) => {
      const result = await service.drop(
        bodyOf(req),
        principalOf(req).userId
      );
      sendSuccess(res, result);
    })
  );
  return router;
}
var handle5;
var init_enrolments_routes = __esm({
  "src/modules/enrolments/enrolments.routes.ts"() {
    init_dist();
    init_respond();
    init_validate();
    init_module_deps();
    init_enrolments_service();
    handle5 = (fn) => (req, res, next) => {
      fn(req, res).catch(next);
    };
  }
});

// src/modules/enrolments/index.ts
var enrolments_exports = {};
__export(enrolments_exports, {
  EnrolmentModel: () => EnrolmentModel,
  createEnrolmentsRouter: () => createEnrolmentsRouter,
  createEnrolmentsService: () => createEnrolmentsService
});
var init_enrolments = __esm({
  "src/modules/enrolments/index.ts"() {
    init_enrolments_service();
    init_enrolments_routes();
    init_enrolment_model();
  }
});
function createUsersRouter(deps) {
  const router = Router();
  const users = createUsersService(deps);
  function accountOf(snapshot) {
    return toAccountDto(snapshot.user, {
      studentProfile: snapshot.studentProfile,
      facultyProfile: snapshot.facultyProfile,
      permissions: snapshot.permissions
    });
  }
  async function reloadAccount(userId) {
    const snapshot = await users.loadPrincipal(userId);
    if (!snapshot) throw new Error("Account disappeared after a successful write");
    return accountOf(snapshot);
  }
  router.get(
    "/admin/students",
    deps.authenticate,
    deps.requirePermission("user:read"),
    validateQuery(listStudentsQuerySchema),
    (request, response, next) => {
      void (async () => {
        try {
          const query = queryOf(request);
          const result = await users.listStudents(query);
          sendPaginated(
            response,
            result.items.map((item) => toStudentProfileDto(item)),
            buildPaginationMeta(query.page, query.pageSize, result.total)
          );
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/admin/students",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("user:manage"),
    deps.idempotency,
    validateBody(createStudentRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const input = bodyOf(request);
          const created = await users.createStudent(input, principalOf(request).userId);
          const snapshot = await users.loadPrincipal(String(created.user._id));
          sendCreated(response, {
            account: snapshot ? accountOf(snapshot) : null,
            temporaryPassword: created.temporaryPassword
          });
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/admin/students/:id",
    deps.authenticate,
    deps.requirePermission("user:read"),
    validateParams(idParamSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const snapshot = await users.loadPrincipal(id);
          if (!snapshot) {
            sendSuccess(response, { student: null });
            return;
          }
          sendSuccess(response, { account: accountOf(snapshot), student: snapshot.studentProfile ? toStudentProfileDto(snapshot.studentProfile) : null });
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.patch(
    "/admin/students/:id",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("user:manage"),
    validateParams(idParamSchema),
    validateBody(updateStudentRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const input = bodyOf(request);
          const updated = await users.updateStudent(id, input, principalOf(request).userId);
          sendSuccess(response, toStudentProfileDto(updated));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/admin/students/:id/reset-password",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("user:manage"),
    validateParams(idParamSchema),
    validateBody(resetAccountPasswordRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const input = bodyOf(request);
          const outcome = await users.resetPasswordByAdmin(id, input, principalOf(request).userId);
          sendSuccess(response, { temporaryPassword: outcome.temporaryPassword });
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/admin/faculty",
    deps.authenticate,
    deps.requirePermission("user:read"),
    validateQuery(listFacultyQuerySchema),
    (request, response, next) => {
      void (async () => {
        try {
          const query = queryOf(request);
          const result = await users.listFaculty(query);
          sendPaginated(
            response,
            result.items.map((item) => toFacultyProfileDto(item)),
            buildPaginationMeta(query.page, query.pageSize, result.total)
          );
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/admin/faculty",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("user:manage"),
    deps.idempotency,
    validateBody(createFacultyRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const input = bodyOf(request);
          const created = await users.createFaculty(input, principalOf(request).userId);
          const snapshot = await users.loadPrincipal(String(created.user._id));
          sendCreated(response, {
            account: snapshot ? accountOf(snapshot) : null,
            temporaryPassword: created.temporaryPassword
          });
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/admin/faculty/:id",
    deps.authenticate,
    deps.requirePermission("user:read"),
    validateParams(idParamSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const snapshot = await users.loadPrincipal(id);
          if (!snapshot) {
            sendSuccess(response, { faculty: null });
            return;
          }
          sendSuccess(response, {
            account: accountOf(snapshot),
            faculty: snapshot.facultyProfile ? toFacultyProfileDto(snapshot.facultyProfile) : null
          });
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.patch(
    "/admin/faculty/:id",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("user:manage"),
    validateParams(idParamSchema),
    validateBody(updateFacultyRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const input = bodyOf(request);
          const updated = await users.updateFaculty(id, input, principalOf(request).userId);
          sendSuccess(response, toFacultyProfileDto(updated));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/admin/faculty/:id/reset-password",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("user:manage"),
    validateParams(idParamSchema),
    validateBody(resetAccountPasswordRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const input = bodyOf(request);
          const outcome = await users.resetPasswordByAdmin(id, input, principalOf(request).userId);
          sendSuccess(response, { temporaryPassword: outcome.temporaryPassword });
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/admin/accounts",
    deps.authenticate,
    deps.requirePermission("user:read"),
    validateQuery(listAccountsQuerySchema),
    (request, response, next) => {
      void (async () => {
        try {
          const query = queryOf(request);
          const result = await users.listAccounts(query);
          sendPaginated(
            response,
            result.items.map((item) => accountOf(item)),
            buildPaginationMeta(query.page, query.pageSize, result.total)
          );
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.patch(
    "/admin/accounts/:id/status",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("user:manage"),
    validateParams(idParamSchema),
    validateBody(updateAccountStatusRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const input = bodyOf(request);
          await users.updateAccountStatus(id, input, principalOf(request).userId);
          sendSuccess(response, await reloadAccount(id));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.patch(
    "/admin/accounts/:id/permissions",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("permission:manage"),
    validateParams(idParamSchema),
    validateBody(updateAccountPermissionsRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const input = bodyOf(request);
          await users.updateAccountPermissions(id, input, principalOf(request).userId);
          sendSuccess(response, await reloadAccount(id));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  return router;
}
var init_users_routes = __esm({
  "src/modules/users/users.routes.ts"() {
    init_dist();
    init_module_deps();
    init_validate();
    init_respond();
    init_users_service();
    init_user_serialiser();
  }
});

// src/modules/users/index.ts
var users_exports = {};
__export(users_exports, {
  AccountsModel: () => AccountsModel,
  FacultyProfileModel: () => FacultyProfileModel,
  PASSWORD_RESET_TOKEN_TTL_MINUTES: () => PASSWORD_RESET_TOKEN_TTL_MINUTES,
  PasswordResetTokenModel: () => PasswordResetTokenModel,
  StudentProfileModel: () => StudentProfileModel,
  UserModel: () => UserModel,
  createUsersRouter: () => createUsersRouter,
  createUsersService: () => createUsersService,
  toAccountDto: () => toAccountDto,
  toAuthSessionDto: () => toAuthSessionDto,
  toFacultyProfileDto: () => toFacultyProfileDto,
  toSessionUserDto: () => toSessionUserDto,
  toStudentProfileDto: () => toStudentProfileDto
});
var init_users = __esm({
  "src/modules/users/index.ts"() {
    init_users_routes();
    init_users_service();
    init_user_serialiser();
    init_user_model();
    init_student_profile_model();
    init_faculty_profile_model();
    init_password_reset_token_model();
  }
});
function createApiRouter(options) {
  const { deps, passwordHasher } = options;
  const router = Router();
  router.use(createAuthRouter(deps, { passwordHasher }));
  router.use(createUsersRouter(deps));
  router.use(createAcademicRouter(deps));
  router.use(createCoursesRouter(deps));
  router.use(createAssignmentsRouter(deps));
  router.use(createEnrolmentsRouter(deps));
  router.use(createAttendanceRouter(deps));
  router.use(createAssessmentsRouter(deps));
  router.use(createTimetableRouter(deps));
  return router;
}
var init_routes = __esm({
  "src/routes.ts"() {
    init_academic();
    init_assessments();
    init_assignments();
    init_attendance();
    init_monitoring_routes();
    init_auth();
    init_courses();
    init_enrolments();
    init_users();
  }
});

// src/app.ts
var app_exports = {};
__export(app_exports, {
  createApp: () => createApp
});
function createApp(dependencies) {
  const { env: env2, logger: logger2, metrics, deps, passwordHasher } = dependencies;
  const app = express();
  applySecurityMiddleware(app, { env: env2, logger: logger2 });
  app.use(requestIdMiddleware());
  app.use(
    compression({
      threshold: 1024,
      filter: (request, response) => {
        if (request.headers["x-no-compression"]) return false;
        return compression.filter(request, response);
      }
    })
  );
  app.use(serverTimingMiddleware());
  for (const { path, router } of dependencies.operationalRouters ?? []) {
    app.use(path, router);
  }
  app.use(
    requestTimeoutMiddleware(env2.REQUEST_TIMEOUT_MS, (request) => {
      logger2.error(
        {
          requestId: request.requestId,
          method: request.method,
          path: request.path,
          timeoutMs: env2.REQUEST_TIMEOUT_MS
        },
        "request exceeded its deadline and was abandoned"
      );
    })
  );
  for (const middleware of dependencies.preRouteMiddleware ?? []) {
    app.use(middleware);
  }
  app.use(env2.API_BASE_PATH, createApiRouter({ deps, passwordHasher }));
  const metricsHandler = (_request, response, next) => {
    void (async () => {
      try {
        metrics.recordCacheStats(deps.cache.stats());
        metrics.setRateLimitDegraded(deps.rateLimiter.metrics().rateLimitDegradedTotal);
        const mongoUp = await deps.mongo.ping();
        metrics.setMongoUp(mongoUp);
        metrics.setRedisUp(await deps.sessions.isAvailable());
        const body = await metrics.render();
        response.setHeader("Content-Type", metrics.contentType());
        response.setHeader("Cache-Control", "no-store");
        response.status(200).send(body);
      } catch (error) {
        next(error);
      }
    })();
  };
  app.get("/metrics", metricsHandler);
  app.use(notFoundHandler());
  app.use(createErrorHandler({ env: env2, logger: logger2 }));
  return app;
}
var init_app = __esm({
  "src/app.ts"() {
    init_error_handler();
    init_security();
    init_request_context();
    init_routes();
  }
});
async function withDeadline(check, label) {
  let timer;
  try {
    const ok = await Promise.race([
      check,
      new Promise((resolve) => {
        timer = setTimeout(() => resolve(false), PROBE_TIMEOUT_MS);
      })
    ]);
    return ok ? { ok: true } : { ok: false, error: `${label} did not respond within ${PROBE_TIMEOUT_MS}ms` };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) };
  } finally {
    if (timer) clearTimeout(timer);
  }
}
function createHealthRouter(deps) {
  const router = Router();
  const startedAt = Date.now();
  router.get("/health", (_request, response) => {
    response.setHeader("Cache-Control", "no-store");
    response.status(200).json({
      status: "ok",
      uptimeSeconds: Math.round((Date.now() - startedAt) / 1e3),
      instance: deps.env.INSTANCE_ID ?? `${process.pid}`,
      service: deps.env.SERVICE_NAME
    });
  });
  router.get("/health/ready", (_request, response, next) => {
    void (async () => {
      try {
        const [mongo, redis] = await Promise.all([
          withDeadline(deps.mongo.ping(), "MongoDB"),
          withDeadline(deps.sessions.isAvailable(), "Redis")
        ]);
        deps.metrics.setMongoUp(mongo.ok);
        deps.metrics.setRedisUp(redis.ok);
        const redisRequired = deps.env.REDIS_REQUIRED;
        const ready = mongo.ok && (redis.ok || !redisRequired);
        response.setHeader("Cache-Control", "no-store");
        response.status(ready ? 200 : 503).json({
          status: ready ? redis.ok ? "ready" : "degraded" : "unavailable",
          checks: {
            mongo: { required: true, ok: mongo.ok, ...mongo.error ? { error: mongo.error } : {} },
            redis: {
              required: redisRequired,
              ok: redis.ok,
              ...redis.error ? { error: redis.error } : {}
            }
          },
          behaviour: redis.ok ? "normal" : redisRequired ? "authentication and rate limiting are unavailable; the instance is not routable" : "cached reads fall back to MongoDB and rate limiting is per-instance",
          instance: deps.env.INSTANCE_ID ?? `${process.pid}`,
          service: deps.env.SERVICE_NAME,
          uptimeSeconds: Math.round((Date.now() - startedAt) / 1e3)
        });
      } catch (error) {
        next(error);
      }
    })();
  });
  return router;
}
var PROBE_TIMEOUT_MS;
var init_health_routes = __esm({
  "src/modules/health/health.routes.ts"() {
    PROBE_TIMEOUT_MS = 2e3;
  }
});

// src/modules/health/index.ts
var init_health = __esm({
  "src/modules/health/index.ts"() {
    init_health_routes();
  }
});
function register(registry, name, schema, io = "output") {
  if (registry.schemas[name]) return { $ref: `#/components/schemas/${name}` };
  try {
    const json = z.toJSONSchema(schema, {
      io,
      unrepresentable: "any"
    });
    delete json["$schema"];
    registry.schemas[name] = json;
  } catch {
    registry.schemas[name] = { type: "object", additionalProperties: true };
  }
  return { $ref: `#/components/schemas/${name}` };
}
function errorResponse(description) {
  return {
    description,
    content: {
      "application/json": { schema: { $ref: "#/components/schemas/ApiErrorResponse" } }
    }
  };
}
function buildOpenApiDocument(options) {
  const { deps } = options;
  const registry = { schemas: {} };
  register(registry, "ApiErrorResponse", apiErrorResponseSchema);
  register(registry, "LoginRequest", loginRequestSchema, "input");
  register(registry, "SaveAttendanceRequest", saveAttendanceRequestSchema, "input");
  register(registry, "AttendanceHistoryQuery", attendanceHistoryQuerySchema, "input");
  register(registry, "CreateAssessmentRequest", createAssessmentRequestSchema, "input");
  register(registry, "SaveAssessmentResultsRequest", saveAssessmentResultsRequestSchema, "input");
  register(registry, "CreateAnnouncementRequest", createAnnouncementRequestSchema, "input");
  register(registry, "CreateCorrectionRequest", createCorrectionRequestSchema, "input");
  register(registry, "ExportRequest", exportRequestSchema, "input");
  register(registry, "ListJobsQuery", listJobsQuerySchema, "input");
  register(registry, "ListReportsQuery", listReportsQuerySchema, "input");
  register(
    registry,
    "UpdateInstitutionalSettingsRequest",
    updateInstitutionalSettingsRequestSchema,
    "input"
  );
  const paths = {};
  const idParam = (name = "id") => ({
    name,
    in: "path",
    required: true,
    schema: { type: "string", pattern: "^[0-9a-fA-F]{24}$" }
  });
  const endpoints = [
    {
      method: "get",
      path: "/health",
      tag: "health",
      summary: "Liveness probe",
      description: "Reports that the process is alive. Consulted by no dependency, so a database outage cannot trigger a restart loop."
    },
    {
      method: "get",
      path: "/health/ready",
      tag: "health",
      summary: "Readiness probe",
      description: "Reports whether this instance should receive traffic. Returns 503 when a required dependency is unreachable."
    },
    {
      method: "post",
      path: "/auth/login",
      tag: "auth",
      body: { name: "LoginRequest", schema: loginRequestSchema },
      summary: "Sign in",
      description: "Authenticates with an institutional email or identifier and issues a session cookie. Rate limited per IP and per account; the response is identical whether or not the account exists."
    },
    {
      method: "post",
      path: "/auth/logout",
      tag: "auth",
      summary: "Sign out",
      description: "Destroys the current session and clears both cookies."
    },
    {
      method: "get",
      path: "/auth/session",
      tag: "auth",
      summary: "Read the current session",
      description: "Returns the signed-in principal, the resolved permission set and a fresh CSRF token."
    },
    {
      method: "post",
      path: "/auth/password/change",
      tag: "auth",
      summary: "Change your own password",
      description: "Verifies the current password, rotates the session and revokes every other session for the account."
    },
    {
      method: "post",
      path: "/auth/password/forgot",
      tag: "auth",
      summary: "Request a password reset",
      description: "Always returns the same acknowledgement, so the endpoint cannot be used to enumerate accounts."
    },
    {
      method: "post",
      path: "/auth/password/reset",
      tag: "auth",
      summary: "Complete a password reset",
      description: "Redeems a single-use reset token and revokes every existing session."
    },
    {
      method: "post",
      path: "/auth/sessions/revoke-all",
      tag: "auth",
      summary: "Sign out everywhere",
      description: "Bumps the account token version so every issued session is rejected."
    },
    {
      method: "get",
      path: "/me",
      tag: "account",
      summary: "Read your own account",
      description: "Returns the account, its role-specific profile and the resolved permission set."
    },
    {
      method: "patch",
      path: "/me",
      tag: "account",
      summary: "Update your own contact details",
      description: "Contact fields only. Academic placement \u2014 programme, batch, section, enrolment number \u2014 is owned by the registrar and is not writable here."
    },
    {
      method: "get",
      path: "/me/sessions",
      tag: "account",
      summary: "List your active sessions",
      description: "Returns each live session with its device, address and last-seen time."
    },
    {
      method: "get",
      path: "/me/dashboard",
      tag: "dashboards",
      summary: "Student dashboard",
      description: "One authorised read assembling the student's attendance standing, subject breakdown, recently published results and announcements.",
      permission: "attendance:read:self"
    },
    {
      method: "get",
      path: "/me/attendance/summary",
      tag: "attendance",
      summary: "Your attendance summary",
      description: "Subject-wise and overall attendance. The overall figure is attended \xF7 conducted across every subject, never the mean of the subject percentages.",
      permission: "attendance:read:self"
    },
    {
      method: "get",
      path: "/me/attendance/history",
      tag: "attendance",
      summary: "Your attendance history",
      description: "Paginated session-level history. Cancelled classes appear with a null status rather than as an absence.",
      permission: "attendance:read:self"
    },
    {
      method: "get",
      path: "/me/attendance/subjects/{id}",
      tag: "attendance",
      summary: "Attendance detail for one subject",
      description: "The subject's requirement, the margin, and the classes needed to recover.",
      permission: "attendance:read:self",
      parameters: [idParam()]
    },
    {
      method: "get",
      path: "/attendance/sessions",
      tag: "attendance",
      summary: "List attendance sessions",
      description: "Sessions within the caller's scope. `mine=true` restricts to offerings the caller teaches.",
      permission: "attendance:read:any"
    },
    {
      method: "post",
      path: "/attendance/sessions",
      tag: "attendance",
      summary: "Create an attendance session",
      description: "Opens a class session. The unique index on course offering, date and period permits a legitimate second class on the same day while preventing an accidental duplicate.",
      permission: "attendance:session:create"
    },
    {
      method: "get",
      path: "/attendance/sessions/{id}",
      tag: "attendance",
      summary: "Read a session with its roster",
      description: "Returns the enrolled roster with each student's existing mark, plus the policy in force.",
      permission: "attendance:read:any",
      parameters: [idParam()]
    },
    {
      method: "put",
      path: "/attendance/sessions/{id}/records",
      tag: "attendance",
      body: { name: "SaveAttendanceRequest", schema: saveAttendanceRequestSchema },
      summary: "Save a roster",
      description: "`mode=draft` persists marks that students never see; `mode=submit` makes them authoritative. Supports an expected version so a concurrent save is rejected rather than overwritten.",
      permission: "attendance:record:write",
      parameters: [idParam()]
    },
    {
      method: "post",
      path: "/attendance/sessions/{id}/cancel",
      tag: "attendance",
      summary: "Cancel a class",
      description: "Cancellation is a property of the session, never of an individual student. A cancelled class is excluded from every denominator for every student.",
      permission: "attendance:session:cancel",
      parameters: [idParam()]
    },
    {
      method: "get",
      path: "/attendance/sessions/{id}/history",
      tag: "attendance",
      summary: "Attendance modification history",
      description: "Every change made to the session, read from the append-only audit trail.",
      permission: "attendance:read:any",
      parameters: [idParam()]
    },
    {
      method: "get",
      path: "/attendance/offerings/{id}/report",
      tag: "reports",
      summary: "Course attendance report",
      description: "Distribution, per-student standing and the students below the requirement.",
      permission: "report:read",
      parameters: [idParam()]
    },
    {
      method: "get",
      path: "/me/assessments",
      tag: "assessments",
      summary: "Your internal assessment results",
      description: "Published CT-1, CT-2 and assignment results only. An ungraded assessment is reported as `not_graded` and never as a zero.",
      permission: "assessment:read:self"
    },
    {
      method: "get",
      path: "/assessments",
      tag: "assessments",
      summary: "List assessments",
      description: "Assessments within the caller's scope, with completion statistics.",
      permission: "assessment:read:any"
    },
    {
      method: "post",
      path: "/assessments",
      tag: "assessments",
      body: { name: "CreateAssessmentRequest", schema: createAssessmentRequestSchema },
      summary: "Define an assessment",
      description: "Maximum marks and weightage default to the institution's configured component, so a hand-typed maximum cannot disagree with the scheme.",
      permission: "assessment:define"
    },
    {
      method: "get",
      path: "/assessments/{id}/results",
      tag: "assessments",
      summary: "Read the marks grid",
      description: "The enrolled roster with each student's result, ready for spreadsheet-style entry.",
      permission: "assessment:read:any",
      parameters: [idParam()]
    },
    {
      method: "put",
      path: "/assessments/{id}/results",
      tag: "assessments",
      body: { name: "SaveAssessmentResultsRequest", schema: saveAssessmentResultsRequestSchema },
      summary: "Save marks",
      description: "Draft or submit a set of marks. Per-row validation failures are reported individually so one bad cell does not lose a whole grid.",
      permission: "assessment:result:write",
      parameters: [idParam()]
    },
    {
      method: "post",
      path: "/assessments/{id}/publish",
      tag: "assessments",
      summary: "Publish results",
      description: "Makes results visible to students. Refuses when rows are ungraded unless the incompleteness is explicitly acknowledged.",
      permission: "assessment:result:publish",
      parameters: [idParam()]
    },
    {
      method: "post",
      path: "/assessments/{id}/unpublish",
      tag: "assessments",
      summary: "Withdraw publication",
      description: "Administrator-only, requires a reason, and is recorded in the audit trail.",
      permission: "assessment:result:unpublish",
      parameters: [idParam()]
    },
    {
      method: "get",
      path: "/assessments/{id}/revisions",
      tag: "assessments",
      summary: "Correction history",
      description: "Every change made to a result after it was published.",
      permission: "assessment:read:any",
      parameters: [idParam()]
    },
    {
      method: "get",
      path: "/faculty/dashboard",
      tag: "dashboards",
      summary: "Faculty dashboard",
      description: "Assigned offerings with pending attendance, draft assessments and the students needing attention, assembled in one read.",
      permission: "attendance:read:any"
    },
    {
      method: "get",
      path: "/admin/dashboard",
      tag: "dashboards",
      summary: "Administrator dashboard",
      description: "Institution totals, workflow queues and recent activity.",
      permission: "report:read"
    },
    {
      method: "get",
      path: "/reports/attendance/shortages",
      tag: "reports",
      summary: "Attendance shortage list",
      description: "Students below the requirement in at least one subject, worst first. A faculty member's report is bounded by their own assignments.",
      permission: "report:read"
    },
    {
      method: "post",
      path: "/reports/export",
      tag: "reports",
      body: { name: "ExportRequest", schema: exportRequestSchema },
      summary: "Export an academic dataset",
      description: "Returns CSV. Above the inline row limit the request is refused with a hint to run it as a background job rather than timing out.",
      permission: "report:export"
    },
    {
      method: "get",
      path: "/audit-logs",
      tag: "audit",
      summary: "Search the audit trail",
      description: "Read-only. There is no update or delete route for an audit entry anywhere in the application, by design.",
      permission: "audit:read"
    },
    {
      method: "get",
      path: "/audit-logs/resource/{resourceType}/{resourceId}",
      tag: "audit",
      summary: "History of one record",
      description: "Every audit entry referring to a specific record \u2014 the question an investigation actually asks.",
      permission: "audit:read"
    },
    {
      method: "get",
      path: "/admin/jobs",
      tag: "jobs",
      summary: "List background jobs",
      description: "Job state is authoritative in MongoDB; the queue transport is only a wake-up signal.",
      permission: "job:read"
    },
    {
      method: "get",
      path: "/admin/jobs/health",
      tag: "jobs",
      summary: "Queue health",
      description: "Queued, running and failed counts, plus the transport actually in use.",
      permission: "job:read"
    },
    {
      method: "post",
      path: "/admin/jobs/{id}/retry",
      tag: "jobs",
      summary: "Retry a finished job",
      description: "Only a terminal job can be retried; a queued or running job would duplicate its work.",
      permission: "job:manage",
      parameters: [idParam()]
    },
    {
      method: "post",
      path: "/admin/imports/{kind}/preview",
      tag: "imports",
      summary: "Validate a CSV without importing it",
      description: "Parses, normalises headers, validates every row and resolves every foreign key. Writes no academic data. Returns row-level errors and a bounded sample.",
      permission: "user:import",
      parameters: [idParam("kind")]
    },
    {
      method: "post",
      path: "/admin/imports/{id}/commit",
      tag: "imports",
      summary: "Apply a validated import",
      description: "Re-validates against current data before writing, because another administrator may have created the same identifier since the preview.",
      permission: "user:import",
      parameters: [idParam()]
    },
    {
      method: "get",
      path: "/announcements",
      tag: "announcements",
      summary: "Your announcement feed",
      description: "Announcements whose audience and academic scope match the caller.",
      permission: "announcement:read"
    },
    {
      method: "post",
      path: "/announcements",
      tag: "announcements",
      body: { name: "CreateAnnouncementRequest", schema: createAnnouncementRequestSchema },
      summary: "Create an announcement",
      description: "Saved as a draft or published immediately, with an explicit audience and scope.",
      permission: "announcement:manage"
    },
    {
      method: "get",
      path: "/me/notifications",
      tag: "notifications",
      summary: "Your notifications",
      description: "Durable in-app notifications. No WebSocket or SSE channel is used; polling is sufficient."
    },
    {
      method: "get",
      path: "/me/notifications/count",
      tag: "notifications",
      summary: "Your unread count",
      description: "Memoised in Redis for a short interval; the durable records remain in MongoDB."
    },
    {
      method: "get",
      path: "/corrections",
      tag: "corrections",
      summary: "Correction requests",
      description: "A reviewer sees every request; a requester sees only their own.",
      permission: "correction:review"
    },
    {
      method: "post",
      path: "/corrections",
      tag: "corrections",
      body: { name: "CreateCorrectionRequest", schema: createCorrectionRequestSchema },
      summary: "Raise a correction request",
      description: "Used once a record is locked. An approval applies the change and appends both a revision and an audit entry.",
      permission: "correction:request"
    },
    {
      method: "get",
      path: "/academic/structure",
      tag: "academic",
      summary: "The whole academic structure",
      description: "Departments, programmes, years, terms, batches and sections in one cached response.",
      permission: "academic:structure:read"
    },
    {
      method: "get",
      path: "/courses",
      tag: "academic",
      summary: "Course catalogue",
      description: "Reusable subject definitions, paginated and searchable.",
      permission: "course:read"
    },
    {
      method: "get",
      path: "/course-offerings",
      tag: "academic",
      summary: "Course offerings",
      description: "A subject taught to one section in one term. Attendance and marks always reference an offering, never a course definition.",
      permission: "offering:read"
    },
    {
      method: "get",
      path: "/settings",
      tag: "settings",
      summary: "Institutional settings",
      description: "Institution profile, session policy, retention windows and role permission bundles.",
      permission: "settings:read"
    },
    {
      method: "patch",
      path: "/settings",
      tag: "settings",
      body: { name: "UpdateInstitutionalSettingsRequest", schema: updateInstitutionalSettingsRequestSchema },
      summary: "Update institutional settings",
      description: "Recorded in the audit trail with a field-level diff.",
      permission: "settings:manage"
    },
    {
      method: "patch",
      path: "/settings/permissions",
      tag: "settings",
      summary: "Change a role's permissions",
      description: "A narrower capability than managing settings: an account that could grant itself a permission has escalated to root. Bumps the token version of every account holding the role.",
      permission: "permission:manage"
    },
    {
      method: "put",
      path: "/settings/attendance-policies",
      tag: "settings",
      summary: "Set an attendance policy",
      description: "Resolution order is course offering \u2192 programme \u2192 institution, so one subject can deviate without duplicating configuration everywhere.",
      permission: "settings:manage"
    },
    {
      method: "put",
      path: "/settings/assessment-schemes",
      tag: "settings",
      summary: "Set an assessment scheme",
      description: "Weighted components with required counts, best-of rules, and how absent or not-submitted work is treated.",
      permission: "settings:manage"
    }
  ];
  for (const endpoint of endpoints) {
    const key = endpoint.path;
    paths[key] = paths[key] ?? {};
    const responses = {
      "200": { description: "Success" }
    };
    for (const code of ERROR_RESPONSES) {
      responses[String(code)] = errorResponse(
        code === 401 ? "Authentication is required, or the session has expired" : code === 403 ? "The account does not hold the required permission, or the record is outside its scope" : code === 404 ? "The record does not exist, or is outside the caller's scope" : code === 409 ? "The request conflicts with the current state of the record" : code === 422 ? "Validation failed; `error.issues` lists the offending fields" : code === 429 ? "Rate limited" : code === 503 ? "A required dependency is unavailable" : "Error"
      );
    }
    paths[key][endpoint.method] = {
      tags: [endpoint.tag],
      summary: endpoint.summary,
      description: endpoint.description,
      operationId: `${endpoint.method}${endpoint.path.replace(/[^a-zA-Z0-9]+(.)/g, (_m, chr) => chr.toUpperCase()).replace(/[^a-zA-Z0-9]/g, "")}`,
      ...endpoint.permission ? { "x-required-permission": endpoint.permission } : {},
      ...endpoint.parameters ? { parameters: endpoint.parameters } : {},
      ...endpoint.body ? {
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: register(registry, endpoint.body.name, endpoint.body.schema, "input")
            }
          }
        }
      } : {},
      ...endpoint.response ? {
        responses: {
          ...responses,
          "200": {
            description: "Success",
            content: {
              "application/json": {
                schema: register(registry, endpoint.response.name, endpoint.response.schema)
              }
            }
          }
        }
      } : { responses }
    };
    if (endpoint.method === "post" && !endpoint.response) {
      const methodSpec = paths[key][endpoint.method];
      const current = methodSpec?.["responses"];
      current["201"] = { description: "Created" };
    }
  }
  const document = {
    openapi: "3.1.0",
    info: {
      title: "University Academic Management System API",
      version: "1.0.0",
      description: "Attendance and internal-assessment management for a university, with student, faculty and administrator portals.\n\n**Authentication** uses a server-side session addressed by an `ams_sid` HTTP-only cookie. Mutating requests must echo the `x-csrf-token` value delivered by `/auth/session` in the `x-csrf-token` header.\n\n**Responses** follow one of two envelopes: `{ data, meta? }` on success and `{ error: { code, message, issues?, requestId? } }` on failure. Branch on `error.code`, never on the message text.\n\n**Academic scope** \u2014 a faculty member may only reach the course offerings they are assigned to. Holding a permission is necessary but not sufficient; every operation is independently checked against the resource's scope."
    },
    servers: [
      { url: "/api/v1", description: "This deployment" }
    ],
    tags: [
      { name: "health", description: "Liveness and readiness probes" },
      { name: "auth", description: "Sign-in, sessions and password management" },
      { name: "account", description: "The signed-in account" },
      { name: "academic", description: "Departments, programmes, terms, batches, sections, courses" },
      { name: "attendance", description: "Attendance sessions, records and summaries" },
      { name: "assessments", description: "CT-1, CT-2 and assignment marks" },
      { name: "dashboards", description: "Purpose-built summary endpoints" },
      { name: "reports", description: "Academic reporting and export" },
      { name: "announcements", description: "Academic announcements" },
      { name: "notifications", description: "In-app notifications" },
      { name: "corrections", description: "Correction workflow for locked records" },
      { name: "imports", description: "Validated CSV import" },
      { name: "jobs", description: "Background job administration" },
      { name: "audit", description: "Append-only audit trail" },
      { name: "settings", description: "Institutional configuration and policy" }
    ],
    paths,
    components: {
      schemas: registry.schemas,
      securitySchemes: {
        sessionCookie: {
          type: "apiKey",
          in: "cookie",
          name: deps.env.SESSION_COOKIE_NAME,
          description: "Opaque server-side session identifier. Cannot be read by JavaScript and is revoked immediately when the account's token version changes."
        }
      }
    },
    security: [{ sessionCookie: [] }]
  };
  return document;
}
var ERROR_RESPONSES;
var init_openapi = __esm({
  "src/modules/openapi/openapi.ts"() {
    init_dist();
    ERROR_RESPONSES = [400, 401, 403, 404, 409, 422, 429, 500, 503];
  }
});
function createOpenApiRouter(deps) {
  const router = Router();
  let cachedDocument = null;
  const documentOf = () => {
    cachedDocument ??= buildOpenApiDocument({ deps });
    return cachedDocument;
  };
  router.get("/openapi.json", (_request, response, next) => {
    try {
      if (!deps.env.OPENAPI_ENABLED) {
        response.status(404).json({
          error: {
            code: "NOT_FOUND",
            message: "API documentation is disabled on this deployment"
          }
        });
        return;
      }
      response.setHeader("Cache-Control", "public, max-age=300");
      response.status(200).json(documentOf());
    } catch (error) {
      next(error);
    }
  });
  router.get("/docs", (_request, response, next) => {
    try {
      if (!deps.env.OPENAPI_ENABLED) {
        response.status(404).type("text/plain").send("API documentation is disabled on this deployment");
        return;
      }
      response.setHeader(
        "Content-Security-Policy",
        [
          "default-src 'none'",
          `script-src ${SCALAR_CDN}`,
          "style-src 'unsafe-inline'",
          "img-src data:",
          "font-src data:",
          "connect-src 'self'",
          "base-uri 'none'",
          "form-action 'none'",
          "frame-ancestors 'none'"
        ].join("; ")
      );
      response.setHeader("Referrer-Policy", "no-referrer");
      response.setHeader("X-Content-Type-Options", "nosniff");
      response.setHeader("Cache-Control", "no-store");
      response.type("html").status(200).send(referencePage());
    } catch (error) {
      next(error);
    }
  });
  return router;
}
function referencePage() {
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Academic Management System \u2014 API reference</title>
    <style>
      body { margin: 0; background: #fbfbfa; color: #1a1a19; }
      .notice {
        font: 13px/1.5 ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
        padding: 12px 20px;
        border-bottom: 1px solid rgba(26, 26, 25, 0.12);
        background: #fff;
      }
      .notice strong { font-weight: 600; }
      .notice code {
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: 12px;
      }
    </style>
  </head>
  <body>
    <p class="notice">
      <strong>Session-authenticated API.</strong> Sign in through the portal first; the
      reference below uses your browser's session cookie. Mutating requests additionally
      require the <code>x-csrf-token</code> header returned by
      <code>GET /api/v1/auth/session</code>.
    </p>
    <script id="api-reference" data-url="openapi.json"></script>
    <script src="${SCALAR_CDN}"></script>
  </body>
</html>
`;
}
var SCALAR_CDN;
var init_openapi_routes = __esm({
  "src/modules/openapi/openapi.routes.ts"() {
    init_openapi();
    SCALAR_CDN = "https://cdn.jsdelivr.net/npm/@scalar/api-reference@1.25.60";
  }
});

// src/modules/openapi/index.ts
var init_openapi2 = __esm({
  "src/modules/openapi/index.ts"() {
    init_openapi_routes();
    init_openapi();
  }
});
function audienceTokenOf(audience) {
  return AUDIENCE_TOKENS[audience];
}
function buildAudienceKey(input) {
  const token = audienceTokenOf(input.audience);
  if (input.scopeType === "none" || !input.scopeId) return token;
  return `${token}:${input.scopeType}:${input.scopeId}`;
}
function buildViewerTokens(input) {
  const tokens = /* @__PURE__ */ new Set();
  for (const audience of input.audienceTokens) {
    tokens.add(audience);
    for (const scope of input.scopeTokens) tokens.add(`${audience}:${scope}`);
  }
  return [...tokens];
}
var announcementSchema, AnnouncementModel, announcementReadSchema, AnnouncementReadModel, INSTITUTION_AUDIENCE_TOKEN, AUDIENCE_TOKENS;
var init_announcement_model = __esm({
  "src/modules/announcements/announcement.model.ts"() {
    init_dist();
    init_schema_conventions();
    announcementSchema = new Schema(
      {
        title: { type: String, required: true, trim: true, minlength: 4, maxlength: 180 },
        body: { type: String, required: true, trim: true, minlength: 10, maxlength: 2e4 },
        audience: {
          type: String,
          required: true,
          enum: ANNOUNCEMENT_AUDIENCES,
          default: "institution"
        },
        scopeType: {
          type: String,
          required: true,
          enum: ANNOUNCEMENT_SCOPE_TYPES,
          default: "none"
        },
        scopeId: { type: "ObjectId", default: null },
        priority: {
          type: String,
          required: true,
          enum: ANNOUNCEMENT_PRIORITIES,
          default: "normal"
        },
        state: {
          type: String,
          required: true,
          enum: ANNOUNCEMENT_STATES,
          default: "draft"
        },
        pinned: { type: Boolean, required: true, default: false },
        publishedAt: { type: Date, default: null },
        publishedByUserId: { type: "ObjectId", ref: "User", default: null },
        expiresAt: { type: Date, default: null },
        attachmentUrl: { type: String, default: null, trim: true, maxlength: 2048 },
        audienceKey: { type: String, required: true, maxlength: 120, index: false },
        ...actorFields,
        ...archiveFields
      },
      baseSchemaOptions
    );
    announcementSchema.index({ state: 1, publishedAt: -1 }, { name: "state_published_desc" });
    announcementSchema.index(
      { audience: 1, audienceKey: 1, publishedAt: -1 },
      { name: "audience_key_published" }
    );
    announcementSchema.index({ scopeType: 1, scopeId: 1, state: 1 }, { name: "scope_state" });
    announcementSchema.index({ pinned: -1, publishedAt: -1 }, { name: "pinned_published" });
    announcementSchema.index({ expiresAt: 1 }, { name: "expires_at" });
    AnnouncementModel = model(
      "Announcement",
      announcementSchema,
      COLLECTIONS.announcements
    );
    announcementReadSchema = new Schema(
      {
        announcementId: { type: "ObjectId", ref: "Announcement", required: true },
        userId: { type: "ObjectId", ref: "User", required: true },
        readAt: { type: Date, required: true, default: () => /* @__PURE__ */ new Date() }
      },
      { ...baseSchemaOptions, timestamps: false }
    );
    announcementReadSchema.index(
      { announcementId: 1, userId: 1 },
      { unique: true, name: "uniq_announcement_user" }
    );
    announcementReadSchema.index({ userId: 1, readAt: -1 }, { name: "user_read_at" });
    AnnouncementReadModel = model(
      "AnnouncementRead",
      announcementReadSchema,
      COLLECTIONS.announcementReads
    );
    INSTITUTION_AUDIENCE_TOKEN = "institution";
    AUDIENCE_TOKENS = {
      institution: INSTITUTION_AUDIENCE_TOKEN,
      students: "student",
      faculty: "faculty",
      administrators: "administrator"
    };
  }
});
function recentDomain(userId) {
  return `recent:${userId}`;
}
function createAnnouncementsService(deps) {
  const { logger: logger2 } = deps;
  function oid2(value) {
    if (!value || !Types.ObjectId.isValid(value)) return null;
    return new Types.ObjectId(value);
  }
  function escapeRegex3(value) {
    return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }
  async function viewerTokenSets(principal) {
    const userId = oid2(principal.userId);
    const audienceTokens = /* @__PURE__ */ new Set(["institution"]);
    const scopeTokens = /* @__PURE__ */ new Set();
    if (!userId) return { audienceTokens: [...audienceTokens], scopeTokens: [] };
    for (const role of principal.roles) {
      if (role === "student") audienceTokens.add("student");
      else if (role === "faculty") audienceTokens.add("faculty");
      else if (role === "admin") audienceTokens.add("administrator");
    }
    if (principal.primaryRole === "admin") audienceTokens.add("administrator");
    const student = await deps.mongo.connection.collection(COLLECTIONS.studentProfiles).findOne({ userId });
    if (student) {
      if (student.departmentId) scopeTokens.add(`department:${toId(student.departmentId)}`);
      if (student.programmeId) scopeTokens.add(`programme:${toId(student.programmeId)}`);
      if (student.batchId) scopeTokens.add(`batch:${toId(student.batchId)}`);
      if (student.sectionId) scopeTokens.add(`section:${toId(student.sectionId)}`);
    }
    const faculty = await deps.mongo.connection.collection(COLLECTIONS.facultyProfiles).findOne({ userId });
    if (faculty?.departmentId) scopeTokens.add(`department:${toId(faculty.departmentId)}`);
    const enrolments = await deps.mongo.connection.collection(COLLECTIONS.enrolments).find({ studentUserId: userId, status: "active" }, { projection: { courseOfferingId: 1 } }).toArray();
    const assignments = await deps.mongo.connection.collection(COLLECTIONS.facultyAssignments).find({ facultyUserId: userId, isActive: true }, { projection: { courseOfferingId: 1 } }).toArray();
    const offeringIds = [
      ...new Set(
        [...enrolments, ...assignments].map((row) => oid2(toId(row["courseOfferingId"]))).filter((value) => value !== null)
      )
    ];
    if (offeringIds.length > 0) {
      const offerings = await deps.mongo.connection.collection(COLLECTIONS.courseOfferings).find({ _id: { $in: offeringIds } }, { projection: { sectionId: 1 } }).toArray();
      for (const offering of offerings) {
        scopeTokens.add(`course_offering:${toId(offering["_id"])}`);
        if (offering["sectionId"]) scopeTokens.add(`section:${toId(offering["sectionId"])}`);
      }
    }
    return { audienceTokens: [...audienceTokens], scopeTokens: [...scopeTokens] };
  }
  function audienceFilter(tokens) {
    const byAudience = /* @__PURE__ */ new Map();
    for (const token of tokens) {
      const audience = token.startsWith("institution") ? "institution" : token.startsWith("student") ? "students" : token.startsWith("faculty") ? "faculty" : token.startsWith("administrator") ? "administrators" : null;
      if (!audience) continue;
      const list = byAudience.get(audience) ?? [];
      list.push(token);
      byAudience.set(audience, list);
    }
    return [...byAudience.entries()].map(([audience, keys]) => ({
      audience,
      audienceKey: { $in: keys }
    }));
  }
  async function loadScopeRefs(rows) {
    const result = /* @__PURE__ */ new Map();
    const byType = /* @__PURE__ */ new Map();
    for (const row of rows) {
      if (row.scopeType === "none" || !row.scopeId) continue;
      const list = byType.get(row.scopeType) ?? [];
      list.push(row.scopeId);
      byType.set(row.scopeType, list);
    }
    const collectionFor = {
      department: COLLECTIONS.departments,
      programme: COLLECTIONS.programmes,
      batch: COLLECTIONS.batches,
      section: COLLECTIONS.sections
    };
    for (const [scopeType, ids] of byType) {
      if (scopeType === "course_offering") {
        const offerings = await deps.mongo.connection.collection(COLLECTIONS.courseOfferings).find({ _id: { $in: ids } }, { projection: { courseId: 1 } }).toArray();
        const courseIds = offerings.map((offering) => oid2(toId(offering["courseId"]))).filter((value) => value !== null);
        const courses = courseIds.length ? await deps.mongo.connection.collection(COLLECTIONS.courses).find({ _id: { $in: courseIds } }, { projection: { code: 1, title: 1 } }).toArray() : [];
        const courseById = new Map(courses.map((course) => [toId(course["_id"]), course]));
        for (const offering of offerings) {
          const course = courseById.get(toId(offering["courseId"]));
          result.set(`course_offering:${toId(offering["_id"])}`, {
            id: toId(offering["_id"]),
            code: typeof course?.["code"] === "string" ? course["code"] : "",
            name: typeof course?.["title"] === "string" ? course["title"] : ""
          });
        }
        continue;
      }
      const collection = collectionFor[scopeType];
      if (!collection) continue;
      const docs = await deps.mongo.connection.collection(collection).find({ _id: { $in: ids } }, { projection: { code: 1, name: 1 } }).toArray();
      for (const doc of docs) {
        result.set(`${scopeType}:${toId(doc["_id"])}`, {
          id: toId(doc["_id"]),
          code: typeof doc["code"] === "string" ? doc["code"] : "",
          name: typeof doc["name"] === "string" ? doc["name"] : ""
        });
      }
    }
    return result;
  }
  async function loadActors(rows) {
    const ids = /* @__PURE__ */ new Set();
    for (const row of rows) {
      if (row.createdBy) ids.add(toId(row.createdBy));
      if (row.publishedByUserId) ids.add(toId(row.publishedByUserId));
    }
    if (ids.size === 0) return /* @__PURE__ */ new Map();
    const actorIds = [...ids].map((value) => oid2(value)).filter((value) => value !== null);
    const users = await deps.mongo.connection.collection(COLLECTIONS.users).find({ _id: { $in: actorIds } }, { projection: { name: 1, email: 1 } }).toArray();
    return new Map(users.map((user) => [toId(user["_id"]), toUserRef(user)]));
  }
  async function loadReadMarkers(userId, rows) {
    if (!userId || rows.length === 0) return /* @__PURE__ */ new Set();
    const userObjectId = oid2(userId);
    if (!userObjectId) return /* @__PURE__ */ new Set();
    const markers = await AnnouncementReadModel.find({
      userId: userObjectId,
      announcementId: { $in: rows.map((row) => row._id) }
    }).select("announcementId").lean();
    return new Set(markers.map((marker) => toId(marker.announcementId)));
  }
  function serialise(row, context) {
    const scope = row.scopeType === "none" || !row.scopeId ? null : context.scopeRefs.get(`${row.scopeType}:${toId(row.scopeId)}`) ?? null;
    return {
      id: toId(row._id),
      title: row.title,
      body: row.body,
      audience: row.audience,
      scopeType: row.scopeType,
      scope,
      priority: row.priority,
      state: row.state,
      pinned: row.pinned,
      publishedAt: toIso(row.publishedAt),
      expiresAt: toIso(row.expiresAt),
      isExpired: row.expiresAt !== null && row.expiresAt.getTime() <= context.now,
      createdBy: row.createdBy ? context.actors.get(toId(row.createdBy)) ?? null : null,
      publishedBy: row.publishedByUserId ? context.actors.get(toId(row.publishedByUserId)) ?? null : null,
      read: context.readIds.size === 0 && row.state !== "published" ? null : context.readIds.has(toId(row._id)),
      attachmentUrl: row.attachmentUrl,
      createdAt: toIso(row.createdAt) ?? (/* @__PURE__ */ new Date(0)).toISOString(),
      updatedAt: toIso(row.updatedAt) ?? (/* @__PURE__ */ new Date(0)).toISOString()
    };
  }
  async function serialiseMany(rows, viewerUserId) {
    const [scopeRefs, actors, readIds] = await Promise.all([
      loadScopeRefs(rows),
      loadActors(rows),
      loadReadMarkers(viewerUserId, rows)
    ]);
    const now = Date.now();
    return rows.map((row) => serialise(row, { scopeRefs, actors, readIds, now }));
  }
  async function runList(filter, query, viewerUserId) {
    const page = Math.max(1, query.page);
    const pageSize = Math.min(200, Math.max(1, query.pageSize));
    const priorityRank = {
      $switch: {
        branches: [
          { case: { $eq: ["$priority", "urgent"] }, then: 3 },
          { case: { $eq: ["$priority", "important"] }, then: 2 }
        ],
        default: 1
      }
    };
    const sortKey = {};
    if (query.pinnedFirst) sortKey["pinned"] = -1;
    if (query.sortBy === "priority") sortKey["__priorityRank"] = -1;
    if (query.sortBy === "createdAt") sortKey["createdAt"] = query.sortDir === "asc" ? 1 : -1;
    if (query.sortBy === "publishedAt") sortKey["publishedAt"] = query.sortDir === "asc" ? 1 : -1;
    sortKey["_id"] = -1;
    const [facets] = await AnnouncementModel.aggregate([
      { $match: filter },
      { $addFields: { __priorityRank: priorityRank } },
      { $sort: sortKey },
      {
        $facet: {
          rows: [{ $skip: (page - 1) * pageSize }, { $limit: pageSize }],
          total: [{ $count: "value" }]
        }
      }
    ]);
    const rows = facets?.rows ?? [];
    const total = facets?.total?.[0]?.value ?? 0;
    return { items: await serialiseMany(rows, viewerUserId), total };
  }
  function baseFilter(query) {
    const filter = {};
    if (query.audience) filter["audience"] = query.audience;
    if (query.scopeType) filter["scopeType"] = query.scopeType;
    const scope = oid2(query.scopeId);
    if (scope) filter["scopeId"] = scope;
    if (query.search) {
      const pattern = new RegExp(escapeRegex3(query.search), "i");
      filter["$and"] = [{ $or: [{ title: pattern }, { body: pattern }] }];
    }
    return filter;
  }
  function notExpiredClause() {
    return { $or: [{ expiresAt: null }, { expiresAt: { $gt: /* @__PURE__ */ new Date() } }] };
  }
  async function getRow(id) {
    const objectId3 = oid2(id);
    if (!objectId3) throw notFound("Announcement", id);
    const row = await AnnouncementModel.findById(objectId3).lean();
    if (!row) throw notFound("Announcement", id);
    return row;
  }
  async function loadOne(row, viewerUserId) {
    const [dto] = await serialiseMany([row], viewerUserId);
    if (!dto) throw notFound("Announcement", toId(row._id));
    return dto;
  }
  async function create(input, principal) {
    const scopeId = oid2(input.scopeId ?? null);
    const now = /* @__PURE__ */ new Date();
    const publish2 = input.publish;
    const audienceKey = buildAudienceKey({
      audience: input.audience,
      scopeType: input.scopeType,
      scopeId: scopeId ? scopeId.toHexString() : null
    });
    const created = await AnnouncementModel.create({
      title: input.title,
      body: input.body,
      audience: input.audience,
      scopeType: input.scopeType,
      scopeId,
      priority: input.priority,
      state: publish2 ? "published" : "draft",
      pinned: input.pinned,
      publishedAt: publish2 ? now : null,
      publishedByUserId: publish2 ? oid2(principal.userId) : null,
      expiresAt: input.expiresAt ? new Date(input.expiresAt) : null,
      attachmentUrl: input.attachmentUrl ?? null,
      audienceKey,
      createdBy: oid2(principal.userId),
      updatedBy: oid2(principal.userId)
    });
    await deps.audit.recordStandalone({
      action: "announcement.created",
      resourceType: ANNOUNCEMENT_RESOURCE,
      resourceId: toId(created._id),
      resourceLabel: created.title,
      actor: { userId: principal.userId, role: principal.primaryRole },
      changes: [
        { field: "state", before: null, after: created.state },
        { field: "audience", before: null, after: created.audience },
        { field: "scopeType", before: null, after: created.scopeType }
      ]
    });
    if (publish2) {
      await deps.audit.recordStandalone({
        action: "announcement.published",
        resourceType: ANNOUNCEMENT_RESOURCE,
        resourceId: toId(created._id),
        resourceLabel: created.title,
        actor: { userId: principal.userId, role: principal.primaryRole }
      });
    }
    await deps.cache.invalidate({ groups: [CACHE_GROUPS.announcements] });
    return loadOne(created.toObject(), principal.userId);
  }
  async function update(id, input, principal) {
    const existing = await getRow(id);
    if (existing.state === "archived") {
      throw invalidStateTransition("An archived announcement cannot be edited");
    }
    const audience = input.audience ?? existing.audience;
    const scopeType = input.scopeType ?? existing.scopeType;
    const scopeId = input.scopeId === void 0 ? existing.scopeId?.toHexString() ?? null : input.scopeId;
    if (scopeType !== "none" && !scopeId) {
      throw validationError("Select the target record for the chosen scope", [
        { path: "scopeId", code: "custom", message: "Select the target record" }
      ]);
    }
    if (scopeType === "none" && scopeId) {
      throw validationError("A scope identifier requires a scope type", [
        { path: "scopeId", code: "custom", message: "Remove the target record" }
      ]);
    }
    const patch = {
      updatedBy: oid2(principal.userId),
      audienceKey: buildAudienceKey({ audience, scopeType, scopeId })
    };
    if (input.title !== void 0) patch["title"] = input.title;
    if (input.body !== void 0) patch["body"] = input.body;
    if (input.audience !== void 0) patch["audience"] = audience;
    if (input.scopeType !== void 0) patch["scopeType"] = scopeType;
    if (input.scopeId !== void 0 || input.scopeType !== void 0) {
      patch["scopeId"] = oid2(scopeId);
    }
    if (input.priority !== void 0) patch["priority"] = input.priority;
    if (input.pinned !== void 0) patch["pinned"] = input.pinned;
    if (input.expiresAt !== void 0) {
      patch["expiresAt"] = input.expiresAt ? new Date(input.expiresAt) : null;
    }
    if (input.attachmentUrl !== void 0) patch["attachmentUrl"] = input.attachmentUrl;
    const updated = await AnnouncementModel.findByIdAndUpdate(existing._id, { $set: patch }, {
      new: true
    }).lean();
    if (!updated) throw notFound("Announcement", id);
    await deps.audit.recordStandalone({
      action: "announcement.updated",
      resourceType: ANNOUNCEMENT_RESOURCE,
      resourceId: toId(updated._id),
      resourceLabel: updated.title,
      actor: { userId: principal.userId, role: principal.primaryRole },
      changes: Object.keys(patch).filter((field) => field !== "updatedBy").map((field) => ({
        field,
        before: existing[field] ?? null,
        after: patch[field] ?? null
      }))
    });
    await deps.cache.invalidate({ groups: [CACHE_GROUPS.announcements] });
    return loadOne(updated, principal.userId);
  }
  async function publish(id, principal) {
    const existing = await getRow(id);
    if (existing.state === "archived") {
      throw invalidStateTransition("An archived announcement cannot be published");
    }
    if (existing.state === "published") {
      return loadOne(existing, principal.userId);
    }
    const updated = await AnnouncementModel.findByIdAndUpdate(
      existing._id,
      {
        $set: {
          state: "published",
          publishedAt: /* @__PURE__ */ new Date(),
          publishedByUserId: oid2(principal.userId),
          updatedBy: oid2(principal.userId)
        }
      },
      { new: true }
    ).lean();
    if (!updated) throw notFound("Announcement", id);
    await deps.audit.recordStandalone({
      action: "announcement.published",
      resourceType: ANNOUNCEMENT_RESOURCE,
      resourceId: toId(updated._id),
      resourceLabel: updated.title,
      actor: { userId: principal.userId, role: principal.primaryRole },
      changes: [{ field: "state", before: existing.state, after: "published" }]
    });
    await deps.cache.invalidate({ groups: [CACHE_GROUPS.announcements] });
    return loadOne(updated, principal.userId);
  }
  async function archive(id, principal, reason) {
    const existing = await getRow(id);
    if (existing.state === "archived") return loadOne(existing, principal.userId);
    const updated = await AnnouncementModel.findByIdAndUpdate(
      existing._id,
      {
        $set: {
          state: "archived",
          status: "archived",
          archivedAt: /* @__PURE__ */ new Date(),
          archivedBy: oid2(principal.userId),
          archiveReason: reason ?? null,
          updatedBy: oid2(principal.userId)
        }
      },
      { new: true }
    ).lean();
    if (!updated) throw notFound("Announcement", id);
    await deps.audit.recordStandalone({
      action: "announcement.archived",
      resourceType: ANNOUNCEMENT_RESOURCE,
      resourceId: toId(updated._id),
      resourceLabel: updated.title,
      actor: { userId: principal.userId, role: principal.primaryRole },
      reason: reason ?? null,
      changes: [{ field: "state", before: existing.state, after: "archived" }]
    });
    await deps.cache.invalidate({ groups: [CACHE_GROUPS.announcements] });
    return loadOne(updated, principal.userId);
  }
  async function listForViewer(principal, query) {
    const { audienceTokens, scopeTokens } = await viewerTokenSets(principal);
    const tokens = buildViewerTokens({ audienceTokens, scopeTokens });
    const filter = {
      state: "published",
      ...baseFilter(query),
      $and: [
        ...baseFilter(query)["$and"] ?? [],
        { $or: audienceFilter(tokens) },
        notExpiredClause()
      ]
    };
    return runList(filter, query, principal.userId);
  }
  async function listForAdmin(query) {
    const filter = baseFilter(query);
    if (query.state) filter["state"] = query.state;
    if (!query.includeExpired) {
      filter["$and"] = [...filter["$and"] ?? [], notExpiredClause()];
    }
    return runList(filter, query, null);
  }
  async function markRead(userId, announcementIds) {
    const userObjectId = oid2(userId);
    const ids = announcementIds.map((value) => oid2(value)).filter((value) => value !== null);
    if (!userObjectId || ids.length === 0) return { updated: 0 };
    const result = await AnnouncementReadModel.bulkWrite(
      ids.map((announcementId) => ({
        updateOne: {
          filter: { announcementId, userId: userObjectId },
          update: { $setOnInsert: { announcementId, userId: userObjectId, readAt: /* @__PURE__ */ new Date() } },
          upsert: true
        }
      })),
      { ordered: false }
    );
    return { updated: (result.upsertedCount ?? 0) + (result.modifiedCount ?? 0) };
  }
  async function recentForViewer(principal, limit) {
    const bounded = Math.min(20, Math.max(1, limit));
    const result = await deps.cache.getOrLoad(
      {
        group: CACHE_GROUPS.announcements,
        domain: recentDomain(principal.userId),
        parts: [bounded]
      },
      {
        ttlSeconds: deps.env.CACHE_ACADEMIC_METADATA_TTL_SECONDS,
        load: async () => {
          const page = await listForViewer(principal, {
            page: 1,
            pageSize: bounded,
            sortBy: "publishedAt",
            sortDir: "desc",
            pinnedFirst: true});
          return page.items;
        }
      }
    );
    return result.value;
  }
  logger2.debug({ module: "announcements" }, "announcements service initialised");
  return {
    create,
    update,
    publish,
    archive,
    listForViewer,
    listForAdmin,
    markRead,
    recentForViewer
  };
}
var ANNOUNCEMENT_RESOURCE;
var init_announcements_service = __esm({
  "src/modules/announcements/announcements.service.ts"() {
    init_dist();
    init_domains();
    init_schema_conventions();
    init_app_error();
    init_serialisation();
    init_announcement_model();
    ANNOUNCEMENT_RESOURCE = "announcement";
  }
});
function createAnnouncementsRouter(deps) {
  const router = Router();
  const service = createAnnouncementsService(deps);
  const canRead = deps.requirePermission("announcement:read");
  const canManage = deps.requirePermission("announcement:manage");
  router.get(
    "/announcements",
    deps.authenticate,
    canRead,
    validateQuery(listAnnouncementsQuerySchema),
    handle6(async (req, res) => {
      const query = queryOf(req);
      const page = await service.listForViewer(principalOf(req), query);
      sendPaginated(res, page.items, buildPaginationMeta(query.page, query.pageSize, page.total));
    })
  );
  router.get(
    "/admin/announcements",
    deps.authenticate,
    canManage,
    validateQuery(listAnnouncementsQuerySchema),
    handle6(async (req, res) => {
      const query = queryOf(req);
      const page = await service.listForAdmin(query);
      sendPaginated(res, page.items, buildPaginationMeta(query.page, query.pageSize, page.total));
    })
  );
  router.post(
    "/announcements",
    deps.requireCsrf,
    deps.authenticate,
    canManage,
    validateBody(createAnnouncementRequestSchema),
    handle6(async (req, res) => {
      const created = await service.create(bodyOf(req), principalOf(req));
      sendCreated(res, created);
    })
  );
  router.patch(
    "/announcements/:id",
    deps.requireCsrf,
    deps.authenticate,
    canManage,
    validateParams(idParamSchema),
    validateBody(updateAnnouncementRequestSchema),
    handle6(async (req, res) => {
      const { id } = paramsOf(req);
      const updated = await service.update(id, bodyOf(req), principalOf(req));
      sendSuccess(res, updated);
    })
  );
  router.post(
    "/announcements/:id/publish",
    deps.requireCsrf,
    deps.authenticate,
    canManage,
    validateParams(idParamSchema),
    handle6(async (req, res) => {
      const { id } = paramsOf(req);
      sendSuccess(res, await service.publish(id, principalOf(req)));
    })
  );
  router.post(
    "/announcements/:id/archive",
    deps.requireCsrf,
    deps.authenticate,
    canManage,
    validateParams(idParamSchema),
    validateBody(archiveBodySchema),
    handle6(async (req, res) => {
      const { id } = paramsOf(req);
      const { reason } = bodyOf(req);
      sendSuccess(res, await service.archive(id, principalOf(req), reason));
    })
  );
  router.post(
    "/announcements/read",
    deps.requireCsrf,
    deps.authenticate,
    canRead,
    validateBody(markAnnouncementReadRequestSchema),
    handle6(async (req, res) => {
      const { announcementIds } = bodyOf(req);
      const result = await service.markRead(principalOf(req).userId, announcementIds);
      sendSuccess(res, result);
    })
  );
  return router;
}
var archiveBodySchema, handle6;
var init_announcements_routes = __esm({
  "src/modules/announcements/announcements.routes.ts"() {
    init_dist();
    init_respond();
    init_validate();
    init_module_deps();
    init_announcements_service();
    archiveBodySchema = z.object({
      reason: z.string().trim().min(3).max(300).optional()
    });
    handle6 = (fn) => (req, res, next) => {
      fn(req, res).catch(next);
    };
  }
});

// src/modules/announcements/index.ts
var announcements_exports = {};
__export(announcements_exports, {
  AnnouncementModel: () => AnnouncementModel,
  AnnouncementReadModel: () => AnnouncementReadModel,
  buildAudienceKey: () => buildAudienceKey,
  buildViewerTokens: () => buildViewerTokens,
  createAnnouncementsRouter: () => createAnnouncementsRouter,
  createAnnouncementsService: () => createAnnouncementsService
});
var init_announcements = __esm({
  "src/modules/announcements/index.ts"() {
    init_announcements_routes();
    init_announcements_service();
    init_announcement_model();
  }
});
function toAuditDto(document) {
  return {
    id: toId(document._id),
    action: document.action,
    actionLabel: AUDIT_ACTION_LABELS[document.action] ?? document.action,
    actor: toUserRef({
      _id: document.actorUserId,
      fullName: document.actorName,
      email: null,
      photoUrl: null
    }),
    actorRole: document.actorRole,
    resourceType: document.resourceType,
    resourceId: document.resourceId ? toId(document.resourceId) : null,
    resourceLabel: document.resourceLabel,
    changes: (document.changes ?? []).map((change) => ({
      field: change.field,
      before: change.before,
      after: change.after
    })),
    reason: document.reason,
    requestId: document.requestId,
    ipAddress: document.ipAddress,
    userAgent: document.userAgent,
    at: requireIso(document.at)
  };
}
async function resolveActorNames(rows) {
  const missing = [
    ...new Set(
      rows.filter((row) => !row.actorName && row.actorUserId).map((row) => toId(row.actorUserId))
    )
  ];
  if (missing.length === 0) return /* @__PURE__ */ new Map();
  const { UserModel: UserModel2 } = await Promise.resolve().then(() => (init_user_model(), user_model_exports));
  const users = await UserModel2.find({ _id: { $in: missing } }, { name: 1 }).lean();
  return new Map(users.map((user) => [toId(user._id), String(user.name ?? "")]));
}
function createAuditRouter(deps) {
  const router = Router();
  router.get(
    "/audit-logs",
    deps.authenticate,
    deps.requirePermission("audit:read"),
    validateQuery(listAuditLogsQuerySchema),
    (request, response, next) => {
      void (async () => {
        try {
          const query = queryOf(request);
          const filter = {};
          if (query.action) filter["action"] = query.action;
          if (query.actorUserId) filter["actorUserId"] = query.actorUserId;
          if (query.resourceType) filter["resourceType"] = query.resourceType;
          if (query.resourceId) filter["resourceId"] = query.resourceId;
          if (query.requestId) filter["requestId"] = query.requestId;
          if (query.from || query.to) {
            const range = {};
            if (query.from) range["$gte"] = /* @__PURE__ */ new Date(`${query.from}T00:00:00.000Z`);
            if (query.to) range["$lte"] = /* @__PURE__ */ new Date(`${query.to}T23:59:59.999Z`);
            filter["at"] = range;
          }
          if (query.search) {
            const term = query.search.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").slice(0, 120);
            filter["$or"] = [
              { resourceLabel: { $regex: term, $options: "i" } },
              { reason: { $regex: term, $options: "i" } }
            ];
          }
          const skip = (query.page - 1) * query.pageSize;
          const [rows, total] = await Promise.all([
            AuditLogModel.find(filter).sort({ at: -1, _id: -1 }).skip(skip).limit(query.pageSize).lean(),
            AuditLogModel.countDocuments(filter)
          ]);
          const typedRows = rows;
          const names = await resolveActorNames(typedRows);
          sendPaginated(
            response,
            typedRows.map(
              (row) => toAuditDto({
                ...row,
                actorName: row.actorName ?? names.get(toId(row.actorUserId)) ?? null
              })
            ),
            buildPaginationMeta(query.page, query.pageSize, total)
          );
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/audit-logs/:id",
    deps.authenticate,
    deps.requirePermission("audit:read"),
    validateParams(idParamSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const row = await AuditLogModel.findById(id).lean();
          if (!row) throw notFound("Audit entry");
          const typed = row;
          const names = await resolveActorNames([typed]);
          sendSuccess(
            response,
            toAuditDto({
              ...typed,
              actorName: typed.actorName ?? names.get(toId(typed.actorUserId)) ?? null
            })
          );
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/audit-logs/resource/:resourceType/:resourceId",
    deps.authenticate,
    deps.requirePermission("audit:read"),
    (request, response, next) => {
      void (async () => {
        try {
          const { resourceType, resourceId } = request.params;
          if (!/^[A-Za-z_]{2,64}$/.test(resourceType)) {
            throw notFound("Resource type");
          }
          const rows = await AuditLogModel.find({ resourceType, resourceId }).sort({ at: -1 }).limit(200).lean();
          sendSuccess(
            response,
            rows.map((row) => toAuditDto(row))
          );
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  return router;
}
var init_audit_routes = __esm({
  "src/modules/audit/audit.routes.ts"() {
    init_dist();
    init_validate();
    init_respond();
    init_app_error();
    init_serialisation();
    init_audit_model();
  }
});

// src/modules/audit/index.ts
var audit_exports = {};
__export(audit_exports, {
  AuditLogModel: () => AuditLogModel,
  auditLabel: () => auditLabel,
  createAuditRouter: () => createAuditRouter,
  createAuditService: () => createAuditService,
  diffFields: () => diffFields,
  sanitiseChanges: () => sanitiseChanges
});
var init_audit = __esm({
  "src/modules/audit/index.ts"() {
    init_audit_routes();
    init_audit_service();
    init_audit_model();
  }
});
var proposedValueSchema, currentValueSchema, correctionRequestSchema, CorrectionRequestModel;
var init_correction_request_model = __esm({
  "src/modules/corrections/correction-request.model.ts"() {
    init_dist();
    init_schema_conventions();
    proposedValueSchema = new Schema(
      {
        status: { type: String, required: true, maxlength: 40 },
        marks: { type: Number, default: null, min: 0, max: 1e3 }
      },
      { _id: false, versionKey: false, strict: "throw" }
    );
    currentValueSchema = new Schema(
      {
        status: { type: String, default: null, maxlength: 40 },
        marks: { type: Number, default: null, min: 0, max: 1e3 },
        maxMarks: { type: Number, default: null, min: 0, max: 1e3 },
        sessionDate: { type: Date, default: null },
        assessmentTitle: { type: String, default: null, maxlength: 140 }
      },
      { _id: false, versionKey: false, strict: "throw" }
    );
    correctionRequestSchema = new Schema(
      {
        resourceType: {
          type: String,
          required: true,
          enum: CORRECTION_RESOURCE_TYPES
        },
        resourceId: { type: "ObjectId", required: true },
        courseOfferingId: { type: "ObjectId", ref: "CourseOffering", required: true },
        studentUserId: { type: "ObjectId", ref: "User", required: true },
        requestedByUserId: { type: "ObjectId", ref: "User", required: true },
        proposedValue: { type: proposedValueSchema, required: true },
        currentValue: { type: currentValueSchema, required: true },
        reason: { type: String, required: true, trim: true, minlength: 3, maxlength: 500 },
        status: {
          type: String,
          required: true,
          enum: CORRECTION_STATUSES,
          default: "pending"
        },
        requestedAt: { type: Date, required: true, default: () => /* @__PURE__ */ new Date() },
        reviewedByUserId: { type: "ObjectId", ref: "User", default: null },
        reviewedAt: { type: Date, default: null },
        reviewNote: { type: String, default: null, maxlength: 1e3 },
        appliedAt: { type: Date, default: null }
      },
      baseSchemaOptions
    );
    correctionRequestSchema.index({ status: 1, requestedAt: -1 }, { name: "status_requested" });
    correctionRequestSchema.index({ resourceType: 1, resourceId: 1 }, { name: "resource" });
    correctionRequestSchema.index({ requestedByUserId: 1, requestedAt: -1 }, { name: "requester_requested" });
    correctionRequestSchema.index(
      { resourceType: 1, resourceId: 1 },
      { unique: true, partialFilterExpression: { status: "pending" }, name: "uniq_pending_resource" }
    );
    CorrectionRequestModel = model(
      "CorrectionRequest",
      correctionRequestSchema,
      COLLECTIONS.correctionRequests
    );
  }
});
function createCorrectionsService(deps) {
  const { logger: logger2 } = deps;
  function oid2(value) {
    if (!value || !Types.ObjectId.isValid(value)) return null;
    return new Types.ObjectId(value);
  }
  function requireOid(value, label) {
    const parsed = oid2(value);
    if (!parsed) throw notFound(label, value ?? "");
    return parsed;
  }
  function isDuplicateKeyError5(error) {
    return typeof error === "object" && error !== null && error.code === 11e3;
  }
  function canReview(principal) {
    return hasPermission(principal.permissions, "correction:review");
  }
  async function loadResource(input) {
    const resourceId = oid2(input.resourceId);
    if (!resourceId) throw notFound("Correction target", input.resourceId);
    if (input.resourceType === "attendance_record") {
      const record = await AttendanceRecordModel.findById(resourceId).lean();
      if (!record) throw notFound("Attendance record", input.resourceId);
      const session = await AttendanceSessionModel.findById(record.sessionId).select("date").lean();
      return {
        courseOfferingId: toId(record.courseOfferingId),
        studentUserId: toId(record.studentUserId),
        currentValue: {
          status: record.status,
          marks: null,
          maxMarks: null,
          sessionDate: session?.date ?? null,
          assessmentTitle: null
        },
        assessmentId: null,
        maxMarks: null
      };
    }
    const result = await AssessmentResultModel.findById(resourceId).lean();
    if (!result) throw notFound("Assessment result", input.resourceId);
    const definition = await AssessmentDefinitionModel.findById(result.assessmentId).select("maxMarks title").lean();
    const maxMarks = typeof definition?.maxMarks === "number" ? definition.maxMarks : null;
    return {
      courseOfferingId: toId(result.courseOfferingId),
      studentUserId: toId(result.studentUserId),
      currentValue: {
        status: result.status,
        marks: result.marks,
        maxMarks,
        sessionDate: null,
        assessmentTitle: typeof definition?.title === "string" ? definition.title : null
      },
      assessmentId: toId(result.assessmentId),
      maxMarks
    };
  }
  function validateProposal(resourceType, proposed, maxMarks) {
    if (resourceType === "attendance_record") {
      if (!ATTENDANCE_STATUSES.includes(proposed.status)) {
        throw validationError("That is not a valid attendance status", [
          {
            path: "proposedValue.status",
            code: "custom",
            message: `Expected one of ${ATTENDANCE_STATUSES.join(", ")}`
          }
        ]);
      }
      if (proposed.marks !== null) {
        throw validationError("An attendance mark cannot carry a score", [
          { path: "proposedValue.marks", code: "custom", message: "Remove the mark" }
        ]);
      }
      return;
    }
    if (!RESULT_STATUSES.includes(proposed.status)) {
      throw validationError("That is not a valid result status", [
        {
          path: "proposedValue.status",
          code: "custom",
          message: `Expected one of ${RESULT_STATUSES.join(", ")}`
        }
      ]);
    }
    const problem = validateMark(
      proposed.marks,
      maxMarks ?? Number.POSITIVE_INFINITY,
      proposed.status
    );
    if (problem) {
      throw validationError(problem, [
        { path: "proposedValue", code: "custom", message: problem }
      ]);
    }
  }
  async function serialiseMany(rows) {
    if (rows.length === 0) return [];
    const { connection } = deps.mongo;
    const studentIds = [...new Set(rows.map((row) => toId(row.studentUserId)))];
    const actorIds = [
      ...new Set(
        rows.flatMap((row) => [toId(row.requestedByUserId), row.reviewedByUserId ? toId(row.reviewedByUserId) : ""]).filter((value) => value.length > 0)
      )
    ];
    const offeringIds = [...new Set(rows.map((row) => toId(row.courseOfferingId)))];
    const [profiles, users, offerings] = await Promise.all([
      connection.collection(COLLECTIONS.studentProfiles).find(
        { userId: { $in: studentIds.map((value) => oid2(value)).filter((value) => value !== null) } },
        { projection: { userId: 1, fullName: 1, enrollmentNumber: 1 } }
      ).toArray(),
      connection.collection(COLLECTIONS.users).find(
        { _id: { $in: actorIds.map((value) => oid2(value)).filter((value) => value !== null) } },
        { projection: { name: 1, email: 1 } }
      ).toArray(),
      connection.collection(COLLECTIONS.courseOfferings).find(
        { _id: { $in: offeringIds.map((value) => oid2(value)).filter((value) => value !== null) } },
        { projection: { courseId: 1 } }
      ).toArray()
    ]);
    const courseIds = offerings.map((offering) => oid2(toId(offering["courseId"]))).filter((value) => value !== null);
    const courses = courseIds.length ? await connection.collection(COLLECTIONS.courses).find({ _id: { $in: courseIds } }, { projection: { code: 1, title: 1 } }).toArray() : [];
    const profileByUser = new Map(profiles.map((profile) => [toId(profile["userId"]), profile]));
    const courseById = new Map(courses.map((course) => [toId(course["_id"]), course]));
    const courseByOffering = new Map(
      offerings.map((offering) => [toId(offering["_id"]), toId(offering["courseId"])])
    );
    const userById = new Map(users.map((user) => [toId(user["_id"]), toUserRef(user)]));
    return rows.map((row) => {
      const profile = profileByUser.get(toId(row.studentUserId));
      const course = courseById.get(courseByOffering.get(toId(row.courseOfferingId)) ?? "");
      return {
        id: toId(row._id),
        resourceType: row.resourceType,
        resourceId: toId(row.resourceId),
        context: {
          studentName: typeof profile?.["fullName"] === "string" ? profile["fullName"] : null,
          enrollmentNumber: typeof profile?.["enrollmentNumber"] === "string" ? profile["enrollmentNumber"] : null,
          courseCode: typeof course?.["code"] === "string" ? course["code"] : null,
          courseTitle: typeof course?.["title"] === "string" ? course["title"] : null,
          sessionDate: toCalendarDate(row.currentValue.sessionDate),
          assessmentTitle: row.currentValue.assessmentTitle,
          currentStatus: row.currentValue.status,
          currentMarks: row.currentValue.marks,
          maxMarks: row.currentValue.maxMarks
        },
        proposedValue: {
          status: row.proposedValue.status,
          marks: row.proposedValue.marks ?? null
        },
        reason: row.reason,
        status: row.status,
        requestedBy: userById.get(toId(row.requestedByUserId)) ?? null,
        requestedAt: toIso(row.requestedAt) ?? (/* @__PURE__ */ new Date(0)).toISOString(),
        reviewedBy: row.reviewedByUserId ? userById.get(toId(row.reviewedByUserId)) ?? null : null,
        reviewedAt: toIso(row.reviewedAt),
        reviewNote: row.reviewNote,
        appliedAt: toIso(row.appliedAt),
        createdAt: toIso(row.createdAt) ?? (/* @__PURE__ */ new Date(0)).toISOString(),
        updatedAt: toIso(row.updatedAt) ?? (/* @__PURE__ */ new Date(0)).toISOString()
      };
    });
  }
  async function loadDto(id) {
    const row = await CorrectionRequestModel.findById(id).lean();
    if (!row) throw notFound("Correction request", toId(id));
    const [dto] = await serialiseMany([row]);
    if (!dto) throw notFound("Correction request", toId(id));
    return dto;
  }
  async function invalidateAfterChange(input) {
    await deps.cache.invalidate({
      groups: [
        CACHE_GROUPS.attendance,
        CACHE_GROUPS.assessments,
        CACHE_GROUPS.dashboards,
        CACHE_GROUPS.reports
      ],
      domains: [
        { group: CACHE_GROUPS.attendance, domain: attendanceDomains.summaryForStudent(input.studentUserId) },
        { group: CACHE_GROUPS.attendance, domain: attendanceDomains.historyForStudent(input.studentUserId) },
        { group: CACHE_GROUPS.attendance, domain: attendanceDomains.reportForOffering(input.courseOfferingId) },
        { group: CACHE_GROUPS.attendance, domain: attendanceDomains.sessionsForOffering(input.courseOfferingId) },
        { group: CACHE_GROUPS.assessments, domain: assessmentDomains.studentView(input.studentUserId) },
        { group: CACHE_GROUPS.assessments, domain: assessmentDomains.reportForOffering(input.courseOfferingId) },
        ...input.assessmentId ? [{ group: CACHE_GROUPS.assessments, domain: assessmentDomains.gridForAssessment(input.assessmentId) }] : []
      ]
    });
  }
  async function request(input, principal) {
    const resource = await loadResource(input);
    validateProposal(input.resourceType, input.proposedValue, resource.maxMarks);
    if (principal.userId !== resource.studentUserId) {
      await assertInstructorScope(deps, principal, resource.courseOfferingId, {
        allowAnyPermission: "correction:review"
      });
    } else if (!hasPermission(principal.permissions, "correction:request")) {
      throw scopeDenied();
    }
    try {
      const created = await CorrectionRequestModel.create({
        resourceType: input.resourceType,
        resourceId: requireOid(input.resourceId, "Correction target"),
        courseOfferingId: requireOid(resource.courseOfferingId, "Course offering"),
        studentUserId: requireOid(resource.studentUserId, "Student"),
        requestedByUserId: requireOid(principal.userId, "Account"),
        proposedValue: {
          status: input.proposedValue.status,
          marks: input.proposedValue.marks ?? null
        },
        currentValue: resource.currentValue,
        reason: input.reason,
        status: "pending",
        requestedAt: /* @__PURE__ */ new Date()
      });
      await deps.audit.recordStandalone({
        action: "correction.requested",
        resourceType: CORRECTION_RESOURCE,
        resourceId: toId(created._id),
        resourceLabel: `${input.resourceType} ${input.resourceId}`,
        actor: { userId: principal.userId, role: principal.primaryRole },
        reason: input.reason,
        changes: [
          { field: "currentStatus", before: resource.currentValue.status, after: input.proposedValue.status },
          { field: "currentMarks", before: resource.currentValue.marks, after: input.proposedValue.marks }
        ]
      });
      return loadDto(created._id);
    } catch (error) {
      if (isDuplicateKeyError5(error)) {
        throw conflict("There is already a pending correction request for this record");
      }
      throw error;
    }
  }
  async function list(query, principal) {
    const page = Math.max(1, query.page);
    const pageSize = Math.min(200, Math.max(1, query.pageSize));
    const filter = {};
    if (query.status) filter["status"] = query.status;
    if (query.pendingOnly) filter["status"] = "pending";
    if (query.resourceType) filter["resourceType"] = query.resourceType;
    const isReviewer = canReview(principal) && !query.mine;
    if (isReviewer) {
      if (query.requestedByUserId) filter["requestedByUserId"] = oid2(query.requestedByUserId);
    } else {
      filter["requestedByUserId"] = oid2(principal.userId);
    }
    const sortField = query.sortBy === "reviewedAt" ? "reviewedAt" : query.sortBy === "status" ? "status" : "requestedAt";
    const sort = { [sortField]: query.sortDir === "asc" ? 1 : -1, _id: -1 };
    const [rows, total] = await Promise.all([
      CorrectionRequestModel.find(filter).sort(sort).skip((page - 1) * pageSize).limit(pageSize).lean(),
      CorrectionRequestModel.countDocuments(filter)
    ]);
    return { items: await serialiseMany(rows), total };
  }
  async function review(id, input, principal) {
    const requestId = oid2(id);
    if (!requestId) throw notFound("Correction request", id);
    const existing = await CorrectionRequestModel.findById(requestId).lean();
    if (!existing) throw notFound("Correction request", id);
    if (existing.status !== "pending") {
      throw invalidStateTransition(`This request has already been ${existing.status}`);
    }
    const now = /* @__PURE__ */ new Date();
    const reviewerId = oid2(principal.userId);
    if (!reviewerId) throw notFound("Reviewer");
    if (input.decision === "reject") {
      const updated = await CorrectionRequestModel.findByIdAndUpdate(
        requestId,
        {
          $set: {
            status: "rejected",
            reviewedByUserId: reviewerId,
            reviewedAt: now,
            reviewNote: input.reviewNote
          }
        },
        { new: true }
      ).lean();
      if (!updated) throw notFound("Correction request", id);
      await deps.audit.recordStandalone({
        action: "correction.rejected",
        resourceType: CORRECTION_RESOURCE,
        resourceId: toId(requestId),
        resourceLabel: `${existing.resourceType} ${toId(existing.resourceId)}`,
        actor: { userId: principal.userId, role: principal.primaryRole },
        reason: input.reviewNote
      });
      return loadDto(requestId);
    }
    const resource = await loadResource({
      resourceType: existing.resourceType,
      resourceId: toId(existing.resourceId)
    });
    if (input.applyImmediately === false) {
      const updated = await CorrectionRequestModel.findByIdAndUpdate(
        requestId,
        {
          $set: {
            status: "approved",
            reviewedByUserId: reviewerId,
            reviewedAt: now,
            reviewNote: input.reviewNote
          }
        },
        { new: true }
      ).lean();
      if (!updated) throw notFound("Correction request", id);
      await deps.audit.recordStandalone({
        action: "correction.approved",
        resourceType: CORRECTION_RESOURCE,
        resourceId: toId(requestId),
        resourceLabel: `${existing.resourceType} ${toId(existing.resourceId)}`,
        actor: { userId: principal.userId, role: principal.primaryRole },
        reason: input.reviewNote,
        changes: [{ field: "applied", before: false, after: false }]
      });
      return loadDto(requestId);
    }
    const proposedStatus = existing.proposedValue.status;
    const proposedMarks = existing.proposedValue.marks ?? null;
    await withTransaction(
      deps.mongo,
      async (session) => {
        const sessionOption = { session: session ?? void 0 };
        if (existing.resourceType === "attendance_record") {
          const record = await AttendanceRecordModel.findById(existing.resourceId).session(session).lean();
          if (!record) throw notFound("Attendance record", toId(existing.resourceId));
          await AttendanceRecordModel.updateOne(
            { _id: existing.resourceId },
            {
              $set: {
                status: proposedStatus,
                correctedAt: now,
                correctedByUserId: reviewerId,
                correctionReason: existing.reason
              },
              $inc: { correctionCount: 1, version: 1 }
            },
            sessionOption
          );
          const buckets = await AttendanceRecordModel.aggregate([
            { $match: { sessionId: record.sessionId } },
            { $group: { _id: "$status", count: { $sum: 1 } } }
          ]).session(session);
          const counts = { present: 0, absent: 0, late: 0, excused: 0 };
          for (const bucket of buckets) {
            if (bucket._id in counts) counts[bucket._id] = bucket.count;
          }
          const total = counts["present"] + counts["absent"] + counts["late"] + counts["excused"];
          await AttendanceSessionModel.updateOne(
            { _id: record.sessionId },
            {
              $set: {
                "counts.present": counts["present"],
                "counts.absent": counts["absent"],
                "counts.late": counts["late"],
                "counts.excused": counts["excused"],
                "counts.total": total,
                updatedBy: reviewerId
              }
            },
            sessionOption
          );
        } else {
          const result = await AssessmentResultModel.findById(existing.resourceId).session(session).lean();
          if (!result) throw notFound("Assessment result", toId(existing.resourceId));
          const definition = await AssessmentDefinitionModel.findById(result.assessmentId).session(session).lean();
          await AssessmentResultModel.updateOne(
            { _id: existing.resourceId },
            {
              $set: {
                status: proposedStatus,
                marks: proposedMarks,
                lastCorrectionReason: existing.reason,
                updatedBy: reviewerId,
                ...proposedStatus === "graded" ? { gradedAt: result.gradedAt ?? now, gradedByUserId: result.gradedByUserId ?? reviewerId } : {}
              },
              $inc: { revisionCount: 1, version: 1 }
            },
            sessionOption
          );
          const revision = {
            resultId: new Types.ObjectId(toId(existing.resourceId)),
            assessmentId: new Types.ObjectId(toId(result.assessmentId)),
            studentUserId: new Types.ObjectId(toId(result.studentUserId)),
            courseOfferingId: new Types.ObjectId(toId(result.courseOfferingId)),
            previousStatus: result.status,
            previousMarks: result.marks,
            newStatus: proposedStatus,
            newMarks: proposedMarks,
            reason: existing.reason,
            changedByUserId: new Types.ObjectId(reviewerId),
            wasPublished: result.publishedAt !== null,
            at: now
          };
          await AssessmentRevisionModel.create(
            [revision],
            sessionOption.session ? sessionOption : void 0
          );
          if (definition) {
            await AssessmentDefinitionModel.updateOne(
              { _id: result.assessmentId },
              { $set: { resultsVersion: newResultsVersion(), updatedBy: reviewerId } },
              sessionOption
            );
          }
        }
        await CorrectionRequestModel.updateOne(
          { _id: requestId },
          {
            $set: {
              status: "approved",
              reviewedByUserId: reviewerId,
              reviewedAt: now,
              reviewNote: input.reviewNote,
              appliedAt: now
            }
          },
          sessionOption
        );
        await deps.audit.record({
          action: "correction.approved",
          resourceType: CORRECTION_RESOURCE,
          resourceId: toId(requestId),
          resourceLabel: `${existing.resourceType} ${toId(existing.resourceId)}`,
          actor: { userId: principal.userId, role: principal.primaryRole },
          reason: input.reviewNote,
          changes: [
            { field: "currentStatus", before: existing.currentValue.status, after: proposedStatus },
            { field: "currentMarks", before: existing.currentValue.marks, after: proposedMarks }
          ],
          session
        });
      },
      { logger: logger2, label: "corrections.review" }
    );
    await invalidateAfterChange({
      studentUserId: resource.studentUserId,
      courseOfferingId: resource.courseOfferingId,
      assessmentId: resource.assessmentId
    });
    return loadDto(requestId);
  }
  async function withdraw(id, reason, principal) {
    const requestId = oid2(id);
    if (!requestId) throw notFound("Correction request", id);
    const existing = await CorrectionRequestModel.findById(requestId).lean();
    if (!existing) throw notFound("Correction request", id);
    if (existing.status !== "pending") {
      throw invalidStateTransition(`This request has already been ${existing.status}`);
    }
    if (toId(existing.requestedByUserId) !== principal.userId && !canReview(principal)) {
      throw scopeDenied();
    }
    const updated = await CorrectionRequestModel.findByIdAndUpdate(
      requestId,
      { $set: { status: "withdrawn", reviewNote: reason, reviewedAt: /* @__PURE__ */ new Date() } },
      { new: true }
    ).lean();
    if (!updated) throw notFound("Correction request", id);
    await deps.audit.recordStandalone({
      action: "correction.withdrawn",
      resourceType: CORRECTION_RESOURCE,
      resourceId: toId(requestId),
      resourceLabel: `${existing.resourceType} ${toId(existing.resourceId)}`,
      actor: { userId: principal.userId, role: principal.primaryRole },
      reason
    });
    return loadDto(requestId);
  }
  logger2.debug({ module: "corrections" }, "corrections service initialised");
  return { request, list, review, withdraw };
}
var CORRECTION_RESOURCE;
var init_corrections_service = __esm({
  "src/modules/corrections/corrections.service.ts"() {
    init_dist();
    init_dist2();
    init_domains();
    init_schema_conventions();
    init_app_error();
    init_mongo();
    init_serialisation();
    init_authorization_middleware();
    init_assessment_result_model();
    init_assessment_revision_model();
    init_assessment_definition_model();
    init_attendance_record_model();
    init_attendance_session_model();
    init_correction_request_model();
    CORRECTION_RESOURCE = "correction_request";
  }
});
function createCorrectionsRouter(deps) {
  const router = Router();
  const service = createCorrectionsService(deps);
  const canRequest = deps.requirePermission("correction:request");
  const canReview = deps.requirePermission("correction:review");
  router.get(
    "/corrections",
    deps.authenticate,
    canRequest,
    validateQuery(listCorrectionRequestsQuerySchema),
    handle7(async (req, res) => {
      const query = queryOf(req);
      const page = await service.list(query, principalOf(req));
      sendPaginated(res, page.items, buildPaginationMeta(query.page, query.pageSize, page.total));
    })
  );
  router.post(
    "/corrections",
    deps.requireCsrf,
    deps.authenticate,
    canRequest,
    validateBody(createCorrectionRequestSchema),
    handle7(async (req, res) => {
      const created = await service.request(bodyOf(req), principalOf(req));
      sendCreated(res, created);
    })
  );
  router.post(
    "/corrections/:id/review",
    deps.requireCsrf,
    deps.authenticate,
    canReview,
    validateParams(idParamSchema),
    validateBody(reviewCorrectionRequestSchema),
    handle7(async (req, res) => {
      const { id } = paramsOf(req);
      sendSuccess(res, await service.review(id, bodyOf(req), principalOf(req)));
    })
  );
  router.post(
    "/corrections/:id/withdraw",
    deps.requireCsrf,
    deps.authenticate,
    canRequest,
    validateParams(idParamSchema),
    validateBody(withdrawCorrectionRequestSchema),
    handle7(async (req, res) => {
      const { id } = paramsOf(req);
      const { reason } = bodyOf(req);
      sendSuccess(res, await service.withdraw(id, reason, principalOf(req)));
    })
  );
  return router;
}
var handle7;
var init_corrections_routes = __esm({
  "src/modules/corrections/corrections.routes.ts"() {
    init_dist();
    init_respond();
    init_validate();
    init_module_deps();
    init_corrections_service();
    handle7 = (fn) => (req, res, next) => {
      fn(req, res).catch(next);
    };
  }
});

// src/modules/corrections/index.ts
var corrections_exports = {};
__export(corrections_exports, {
  CorrectionRequestModel: () => CorrectionRequestModel,
  createCorrectionsRouter: () => createCorrectionsRouter,
  createCorrectionsService: () => createCorrectionsService
});
var init_corrections = __esm({
  "src/modules/corrections/index.ts"() {
    init_corrections_routes();
    init_corrections_service();
    init_correction_request_model();
  }
});
function createNotificationsService(deps) {
  function oid2(value) {
    if (!value || !Types.ObjectId.isValid(value)) return null;
    return new Types.ObjectId(value);
  }
  function isDuplicateOnlyError(error) {
    if (typeof error !== "object" || error === null) return false;
    const candidate = error;
    if (candidate.code === 11e3) return true;
    if (Array.isArray(candidate.writeErrors) && candidate.writeErrors.length > 0) {
      return candidate.writeErrors.every((entry) => entry.code === 11e3);
    }
    return false;
  }
  function serialise(row) {
    return {
      id: toId(row._id),
      type: row.type,
      priority: row.priority,
      title: row.title,
      body: row.body,
      link: row.link,
      read: row.read,
      readAt: toIso(row.readAt),
      refType: row.refType,
      refId: toIdOrNull(row.refId),
      createdAt: toIso(row.createdAt) ?? (/* @__PURE__ */ new Date(0)).toISOString()
    };
  }
  async function unreadDomainInvalidate(userId) {
    await deps.cache.invalidate({
      domains: [{ group: CACHE_GROUPS.notifications, domain: notificationDomains.unreadForUser(userId) }]
    });
  }
  async function buildDocuments(intents) {
    const settings = await deps.settings.get();
    const retentionDays = settings.retention.notificationRetentionDays;
    const expiresAt = new Date(Date.now() + retentionDays * 24 * 60 * 60 * 1e3);
    const documents = [];
    const userIds = [];
    for (const raw of intents) {
      const intent = notificationIntentSchema.parse(raw);
      if (intent.link !== null && !isSafeAppLink(intent.link)) {
        throw validationError("A notification link must be an app-relative path", [
          {
            path: "link",
            code: "custom",
            message: "Use a path such as /dashboard/results, not an absolute URL"
          }
        ]);
      }
      for (const userId of intent.userIds) {
        const objectId3 = oid2(userId);
        if (!objectId3) continue;
        userIds.push(userId);
        documents.push({
          userId: objectId3,
          type: intent.type,
          priority: intent.priority,
          title: intent.title,
          body: intent.body,
          link: intent.link,
          read: false,
          readAt: null,
          refType: intent.refType,
          refId: oid2(intent.refId ?? null),
          dedupeKey: intent.dedupeKey,
          expiresAt
        });
      }
    }
    return { documents, userIds };
  }
  async function deliver(intents) {
    if (intents.length === 0) return { inserted: 0 };
    const { documents, userIds } = await buildDocuments(intents);
    if (documents.length === 0) return { inserted: 0 };
    let inserted = documents.length;
    try {
      await NotificationModel.insertMany(documents, { ordered: false });
    } catch (error) {
      if (!isDuplicateOnlyError(error)) throw error;
      const writeErrors = error.writeErrors ?? [];
      inserted = Math.max(0, documents.length - writeErrors.length);
      deps.logger.debug(
        { attempted: documents.length, duplicates: writeErrors.length },
        "notification fan-out collapsed duplicate deliveries"
      );
    }
    for (const userId of new Set(userIds)) await unreadDomainInvalidate(userId);
    return { inserted };
  }
  async function unreadCount(userId) {
    const userObjectId = oid2(userId);
    if (!userObjectId) return { unread: 0, byType: {} };
    const result = await deps.cache.getOrLoad(
      {
        group: CACHE_GROUPS.notifications,
        domain: notificationDomains.unreadForUser(userId)
      },
      {
        ttlSeconds: deps.env.CACHE_NOTIFICATION_COUNT_TTL_SECONDS,
        load: async () => {
          const rows = await NotificationModel.aggregate([
            { $match: { userId: userObjectId, read: false } },
            { $group: { _id: "$type", count: { $sum: 1 } } }
          ]);
          const byType = {};
          let unread = 0;
          for (const row of rows) {
            byType[row._id] = row.count;
            unread += row.count;
          }
          return { unread, byType };
        }
      }
    );
    return result.value;
  }
  async function markAllRead(userId) {
    const userObjectId = oid2(userId);
    if (!userObjectId) return { updated: 0, unread: 0 };
    const now = /* @__PURE__ */ new Date();
    const result = await NotificationModel.updateMany(
      { userId: userObjectId, read: false },
      { $set: { read: true, readAt: now } }
    );
    if (result.modifiedCount > 0) await unreadDomainInvalidate(userId);
    return { updated: result.modifiedCount, unread: 0 };
  }
  async function resolveBroadcast(target) {
    const { StudentProfileModel: StudentProfileModel2 } = await Promise.resolve().then(() => (init_student_profile_model(), student_profile_model_exports));
    const { FacultyProfileModel: FacultyProfileModel2 } = await Promise.resolve().then(() => (init_faculty_profile_model(), faculty_profile_model_exports));
    const wantsStudents = target.audience === "students" || target.audience === "everyone";
    const wantsFaculty = target.audience === "faculty" || target.audience === "everyone";
    const studentUserIds = [];
    if (wantsStudents) {
      const filter = { status: "active" };
      const departmentId = oid2(target.departmentId);
      if (departmentId) filter["departmentId"] = departmentId;
      const programmeId = oid2(target.programmeId);
      if (programmeId) filter["programmeId"] = programmeId;
      const batchId = oid2(target.batchId);
      if (batchId) filter["batchId"] = batchId;
      const sectionId = oid2(target.sectionId);
      if (sectionId) filter["sectionId"] = sectionId;
      const termId = oid2(target.termId);
      if (termId) {
        const { EnrolmentModel: EnrolmentModel2 } = await Promise.resolve().then(() => (init_enrolment_model(), enrolment_model_exports));
        const enrolled = await EnrolmentModel2.distinct("studentUserId", {
          termId,
          status: "active"
        });
        filter["userId"] = { $in: enrolled };
      }
      const profiles = await StudentProfileModel2.find(filter, { userId: 1 }).lean();
      for (const profile of profiles) {
        const id = oid2(toId(profile.userId));
        if (id) studentUserIds.push(id);
      }
    }
    const facultyUserIds = [];
    if (wantsFaculty) {
      const filter = { status: "active" };
      const departmentId = oid2(target.departmentId);
      if (departmentId) filter["departmentId"] = departmentId;
      const profiles = await FacultyProfileModel2.find(filter, { userId: 1 }).lean();
      for (const profile of profiles) {
        const id = oid2(toId(profile.userId));
        if (id) facultyUserIds.push(id);
      }
    }
    return { studentUserIds, facultyUserIds };
  }
  async function previewBroadcast(target) {
    const { studentUserIds, facultyUserIds } = await resolveBroadcast(target);
    return {
      students: studentUserIds.length,
      faculty: facultyUserIds.length,
      total: studentUserIds.length + facultyUserIds.length
    };
  }
  async function broadcast(input) {
    const { studentUserIds, facultyUserIds } = await resolveBroadcast(input.target);
    const recipients = [...studentUserIds, ...facultyUserIds];
    if (recipients.length === 0) {
      return { recipients: 0, delivered: 0, queued: false };
    }
    const contentKey = `${input.title}|${input.body}`.slice(0, 120);
    let delivered = 0;
    const CHUNK = 200;
    for (let offset = 0; offset < recipients.length; offset += CHUNK) {
      const chunk = recipients.slice(offset, offset + CHUNK);
      const result = await deliver(
        chunk.map((userId) => ({
          userIds: [userId.toHexString()],
          type: "administrative",
          priority: input.priority,
          title: input.title,
          body: input.body,
          link: input.link,
          refType: "broadcast",
          refId: null,
          dedupeKey: `broadcast:${contentKey}:${userId.toHexString()}`
        }))
      );
      delivered += result.inserted;
    }
    deps.logger.info(
      {
        recipients: recipients.length,
        delivered,
        audience: input.target.audience,
        departmentId: input.target.departmentId,
        batchId: input.target.batchId
      },
      "administrative broadcast sent"
    );
    deps.cache.invalidate({ groups: [CACHE_GROUPS.notifications] });
    return { recipients: recipients.length, delivered, queued: false };
  }
  return {
    async notify(intent) {
      return deliver([intent]);
    },
    async notifyMany(intents) {
      return deliver(intents);
    },
    async list(userId, query) {
      const userObjectId = oid2(userId);
      if (!userObjectId) return { items: [], total: 0 };
      const page = Math.max(1, query.page);
      const pageSize = Math.min(200, Math.max(1, query.pageSize));
      const filter = { userId: userObjectId };
      if (query.unreadOnly) filter["read"] = false;
      if (query.type) filter["type"] = query.type;
      const sort = { createdAt: query.sortDir === "asc" ? 1 : -1 };
      const [rows, total] = await Promise.all([
        NotificationModel.find(filter).sort(sort).skip((page - 1) * pageSize).limit(pageSize).lean(),
        NotificationModel.countDocuments(filter)
      ]);
      return { items: rows.map(serialise), total };
    },
    async unreadCount(userId) {
      return unreadCount(userId);
    },
    async markRead(userId, notificationIds) {
      const userObjectId = oid2(userId);
      if (!userObjectId) return { updated: 0, unread: 0 };
      const filter = { userId: userObjectId, read: false };
      if (notificationIds && notificationIds.length > 0) {
        const ids = notificationIds.map((value) => oid2(value)).filter((value) => value !== null);
        if (ids.length === 0) {
          const current2 = await unreadCount(userId);
          return { updated: 0, unread: current2.unread };
        }
        filter["_id"] = { $in: ids };
      } else {
        return markAllRead(userId);
      }
      const now = /* @__PURE__ */ new Date();
      const result = await NotificationModel.updateMany(filter, {
        $set: { read: true, readAt: now }
      });
      if (result.modifiedCount > 0) await unreadDomainInvalidate(userId);
      const current = await unreadCount(userId);
      return { updated: result.modifiedCount, unread: current.unread };
    },
    async markAllRead(userId) {
      return markAllRead(userId);
    },
    previewBroadcast,
    broadcast,
    async purgeExpired() {
      const result = await NotificationModel.deleteMany({ expiresAt: { $lte: /* @__PURE__ */ new Date() } });
      return result.deletedCount ?? 0;
    }
  };
}
var init_notifications_service = __esm({
  "src/modules/notifications/notifications.service.ts"() {
    init_dist();
    init_domains();
    init_app_error();
    init_serialisation();
    init_notification_model();
  }
});
function createNotificationsRouter(deps) {
  const router = Router();
  const service = createNotificationsService(deps);
  router.get(
    "/me/notifications",
    deps.authenticate,
    validateQuery(listNotificationsQuerySchema),
    handle8(async (req, res) => {
      const query = queryOf(req);
      const page = await service.list(principalOf(req).userId, query);
      sendPaginated(res, page.items, buildPaginationMeta(query.page, query.pageSize, page.total));
    })
  );
  router.get(
    "/me/notifications/count",
    deps.authenticate,
    handle8(async (req, res) => {
      sendSuccess(res, await service.unreadCount(principalOf(req).userId));
    })
  );
  router.post(
    "/me/notifications/read",
    deps.requireCsrf,
    deps.authenticate,
    validateBody(markNotificationsReadRequestSchema),
    handle8(async (req, res) => {
      const { notificationIds } = bodyOf(req);
      const result = await service.markRead(principalOf(req).userId, notificationIds);
      sendSuccess(res, result);
    })
  );
  const canBroadcast = deps.requirePermission("announcement:manage");
  router.get(
    "/admin/notifications/target-preview",
    deps.authenticate,
    canBroadcast,
    handle8(async (req, res) => {
      const parsed = broadcastTargetSchema.safeParse({
        audience: req.query["audience"] ?? "students",
        departmentId: req.query["departmentId"] ?? null,
        programmeId: req.query["programmeId"] ?? null,
        batchId: req.query["batchId"] ?? null,
        sectionId: req.query["sectionId"] ?? null,
        termId: req.query["termId"] ?? null
      });
      if (!parsed.success) {
        throw validationError(
          "Choose at least one group to send to",
          parsed.error.issues.map((issue) => ({
            path: issue.path.join("."),
            code: "invalid_value",
            message: issue.message
          }))
        );
      }
      sendSuccess(res, await service.previewBroadcast(parsed.data));
    })
  );
  router.post(
    "/admin/notifications/broadcast",
    deps.authenticate,
    canBroadcast,
    validateBody(broadcastNotificationRequestSchema),
    handle8(async (req, res) => {
      sendCreated(res, await service.broadcast(bodyOf(req)));
    })
  );
  return router;
}
var handle8;
var init_notifications_routes = __esm({
  "src/modules/notifications/notifications.routes.ts"() {
    init_dist();
    init_respond();
    init_app_error();
    init_validate();
    init_module_deps();
    init_notifications_service();
    handle8 = (fn) => (req, res, next) => {
      fn(req, res).catch(next);
    };
  }
});

// src/modules/notifications/index.ts
var notifications_exports = {};
__export(notifications_exports, {
  NotificationModel: () => NotificationModel,
  createNotificationsRouter: () => createNotificationsRouter,
  createNotificationsService: () => createNotificationsService,
  isSafeAppLink: () => isSafeAppLink
});
var init_notifications = __esm({
  "src/modules/notifications/index.ts"() {
    init_notifications_routes();
    init_notifications_service();
    init_notification_model();
  }
});

// src/modules/jobs/job.model.ts
var job_model_exports = {};
__export(job_model_exports, {
  DEFAULT_JOB_MAX_ATTEMPTS: () => DEFAULT_JOB_MAX_ATTEMPTS,
  JobModel: () => JobModel
});
var jobSchema, JobModel, DEFAULT_JOB_MAX_ATTEMPTS;
var init_job_model = __esm({
  "src/modules/jobs/job.model.ts"() {
    init_dist();
    init_schema_conventions();
    jobSchema = new Schema(
      {
        type: { type: String, required: true, enum: JOB_TYPES },
        status: {
          type: String,
          required: true,
          enum: JOB_STATUSES,
          default: "queued"
        },
        priority: { type: Number, required: true, default: 0, min: 0, max: 100 },
        progress: { type: Number, required: true, default: 0, min: 0, max: 100 },
        attempts: { type: Number, required: true, default: 0, min: 0 },
        maxAttempts: { type: Number, required: true, default: 5, min: 1, max: 20 },
        runAt: { type: Date, required: true, default: () => /* @__PURE__ */ new Date() },
        startedAt: { type: Date, default: null },
        finishedAt: { type: Date, default: null },
        lastError: { type: String, default: null, maxlength: 4e3 },
        failureCode: { type: String, default: null, maxlength: 64 },
        createdByUserId: { type: Schema.Types.ObjectId, ref: "User", default: null },
        requestId: { type: String, default: null, maxlength: 128 },
        payload: { type: Schema.Types.Mixed, required: true, default: () => ({}) },
        payloadSummary: { type: Schema.Types.Mixed, required: true, default: () => ({}) },
        resultSummary: { type: Schema.Types.Mixed, default: null },
        leaseOwner: { type: String, default: null, maxlength: 128 },
        leaseExpiresAt: { type: Date, default: null },
        dedupeKey: { type: String, default: null, maxlength: 200 }
      },
      baseSchemaOptions
    );
    jobSchema.index({ status: 1, runAt: 1, priority: -1 }, { name: "claim" });
    jobSchema.index({ type: 1, status: 1 }, { name: "type_status" });
    jobSchema.index({ createdByUserId: 1, createdAt: -1 }, { name: "creator_created" });
    jobSchema.index({ leaseExpiresAt: 1 }, { name: "lease_expiry", sparse: true });
    jobSchema.index(
      { dedupeKey: 1 },
      {
        unique: true,
        name: "uniq_dedupe",
        partialFilterExpression: { dedupeKey: { $type: "string" }, status: { $in: ["queued", "running"] } }
      }
    );
    JobModel = model("Job", jobSchema, COLLECTIONS.jobs);
    DEFAULT_JOB_MAX_ATTEMPTS = 5;
  }
});
function createDashboardService(deps, injected = {}) {
  const attendanceSummary = injected.attendanceSummary ?? createAttendanceSummaryService(deps);
  const assessments = injected.assessments ?? createAssessmentsService(deps);
  const announcements = injected.announcements ?? createAnnouncementsService(deps);
  const notifications = injected.notifications ?? createNotificationsService(deps);
  async function student(principal) {
    if (principal.primaryRole !== "student") throw scopeDenied("This summary is for students");
    const cacheKey = {
      group: CACHE_GROUPS.dashboards,
      domain: dashboardDomains.student(principal.userId)
    };
    const result = await deps.cache.getOrLoad(cacheKey, {
      ttlSeconds: deps.env.CACHE_DASHBOARD_STUDENT_TTL_SECONDS,
      load: async () => {
        const { StudentProfileModel: StudentProfileModel2 } = await Promise.resolve().then(() => (init_student_profile_model(), student_profile_model_exports));
        const { AcademicTermModel: AcademicTermModel2 } = await Promise.resolve().then(() => (init_academic_model(), academic_model_exports));
        const profile = await StudentProfileModel2.findOne({ userId: principal.userId }).populate("programmeId", "code name").populate("batchId", "code name").populate("sectionId", "code name").populate("departmentId", "code name").lean();
        if (!profile) throw scopeDenied("No student record is associated with this account");
        const term = await AcademicTermModel2.findOne({ isCurrent: true, status: "active" }).lean();
        const summary = await attendanceSummary.summariseStudent({
          studentUserId: principal.userId,
          termId: term ? toId(term._id) : null
        });
        const offeringIds = summary.subjects.map((subject) => subject.offering.id);
        const totalsByOffering = /* @__PURE__ */ new Map();
        if (offeringIds.length > 0) {
          const totals = await Promise.all(
            offeringIds.map(
              (offeringId) => assessments.internalTotalsFor(offeringId, [principal.userId])
            )
          );
          for (const [index, rows] of totals.entries()) {
            const offeringId = offeringIds[index];
            const row = rows[0];
            if (offeringId && row) {
              totalsByOffering.set(offeringId, {
                achieved: row.achieved,
                maximum: row.maximum,
                complete: row.isComplete
              });
            }
          }
        }
        const subjects = summary.subjects.map((subject) => {
          const total = totalsByOffering.get(subject.offering.id);
          return {
            offeringId: subject.offering.id,
            courseCode: subject.offering.courseCode,
            courseTitle: subject.offering.courseTitle,
            credits: subject.offering.credits,
            instructors: subject.offering.instructors,
            conducted: subject.counts.conducted,
            attended: subject.counts.attended,
            percentage: subject.percentage,
            requiredPercentage: subject.requiredPercentage,
            standing: subject.standing,
            classesNeededToRecover: subject.recovery.classesNeededToRecover,
            internalTotal: total?.achieved ?? null,
            internalMaximum: total?.maximum ?? null,
            internalComplete: total?.complete ?? false
          };
        });
        const assessmentView = await assessments.studentView({
          studentUserId: principal.userId,
          termId: term ? toId(term._id) : void 0
        });
        const [recentAnnouncements, unread] = await Promise.all([
          announcements.recentForViewer(principal, 5),
          notifications.unreadCount(principal.userId)
        ]);
        const shortfall = subjects.filter((subject) => subject.standing === "short" || subject.standing === "warning").sort((a, b) => (a.percentage ?? 0) - (b.percentage ?? 0));
        return {
          student: {
            id: principal.userId,
            fullName: profile.fullName,
            enrollmentNumber: profile.enrollmentNumber,
            photoUrl: profile.photoUrl ?? null
          },
          context: {
            programme: toNamedRef(profile.programmeId),
            batch: toNamedRef(profile.batchId),
            section: toNamedRef(profile.sectionId),
            department: toNamedRef(profile.departmentId),
            term: term ? toNamedRef(term) : null,
            termPeriod: term ? { startDate: term.startDate, endDate: term.endDate } : null
          },
          attendance: summary.overall ? {
            conducted: summary.overall.conducted,
            present: summary.overall.present,
            absent: summary.overall.absent,
            late: summary.overall.late,
            excused: summary.overall.excused,
            attended: summary.overall.attended,
            missed: summary.overall.missed,
            percentage: summary.overall.percentage,
            requiredPercentage: summary.overall.requiredPercentage,
            standing: summary.overall.standing,
            recovery: summary.overall.recovery
          } : null,
          subjects,
          shortfallSubjects: shortfall,
          recentResults: assessmentView.recentResults,
          announcements: recentAnnouncements,
          notifications: { unread: unread.unread },
          policy: summary.policy,
          generatedAt: (/* @__PURE__ */ new Date()).toISOString(),
          cached: false
        };
      },
      cacheable: (value) => value.subjects.length >= 0
    });
    return { ...result.value, cached: result.source === "cache" };
  }
  async function faculty(principal) {
    const cacheKey = {
      group: CACHE_GROUPS.dashboards,
      domain: dashboardDomains.faculty(principal.userId)
    };
    const result = await deps.cache.getOrLoad(cacheKey, {
      ttlSeconds: deps.env.CACHE_DASHBOARD_FACULTY_TTL_SECONDS,
      load: async () => {
        const { FacultyProfileModel: FacultyProfileModel2 } = await Promise.resolve().then(() => (init_faculty_profile_model(), faculty_profile_model_exports));
        const { FacultyAssignmentModel: FacultyAssignmentModel2 } = await Promise.resolve().then(() => (init_faculty_assignment_model(), faculty_assignment_model_exports));
        const { AttendanceSessionModel: AttendanceSessionModel2 } = await Promise.resolve().then(() => (init_attendance_session_model(), attendance_session_model_exports));
        const { AssessmentDefinitionModel: AssessmentDefinitionModel2 } = await Promise.resolve().then(() => (init_assessment_definition_model(), assessment_definition_model_exports));
        const { AssessmentResultModel: AssessmentResultModel2 } = await Promise.resolve().then(() => (init_assessment_result_model(), assessment_result_model_exports));
        const { EnrolmentModel: EnrolmentModel2 } = await Promise.resolve().then(() => (init_enrolment_model(), enrolment_model_exports));
        const { CourseOfferingModel: CourseOfferingModel2 } = await Promise.resolve().then(() => (init_course_offering_model(), course_offering_model_exports));
        const { AcademicTermModel: AcademicTermModel2 } = await Promise.resolve().then(() => (init_academic_model(), academic_model_exports));
        const { AuditLogModel: AuditLogModel2 } = await Promise.resolve().then(() => (init_audit_model(), audit_model_exports));
        const profile = await FacultyProfileModel2.findOne({ userId: principal.userId }).populate("departmentId", "code name").lean();
        if (!profile) throw scopeDenied("No faculty record is associated with this account");
        const term = await AcademicTermModel2.findOne({ isCurrent: true, status: "active" }).lean();
        const assignments = await FacultyAssignmentModel2.find({
          facultyUserId: principal.userId,
          isActive: true
        }).populate("courseOfferingId").lean();
        const offeringIds = assignments.map((assignment) => toId(assignment.courseOfferingId?._id ?? assignment.courseOfferingId)).filter((id) => id.length > 0);
        const institutionSettings = await deps.settings.get();
        const zone = institutionSettings.institution.timezone;
        const localDay = new Intl.DateTimeFormat("en-CA", {
          timeZone: zone,
          year: "numeric",
          month: "2-digit",
          day: "2-digit"
        }).format(/* @__PURE__ */ new Date());
        const todayStart = /* @__PURE__ */ new Date(`${localDay}T00:00:00.000Z`);
        if (offeringIds.length === 0) {
          const [recentAnnouncements2, unread2] = await Promise.all([
            announcements.recentForViewer(principal, 5),
            notifications.unreadCount(principal.userId)
          ]);
          return {
            faculty: {
              id: principal.userId,
              fullName: profile.fullName,
              employeeCode: profile.employeeCode,
              photoUrl: profile.photoUrl ?? null
            },
            context: { department: toNamedRef(profile.departmentId), term: term ? toNamedRef(term) : null },
            assignments: [],
            totals: {
              activeOfferings: 0,
              distinctSections: 0,
              enrolledStudents: 0,
              pendingAttendanceSessions: 0,
              draftAssessments: 0,
              incompleteAssessments: 0,
              studentsBelowThreshold: 0
            },
            pendingAttendance: [],
            draftAssessments: [],
            recentActivity: [],
            announcements: recentAnnouncements2,
            notifications: { unread: unread2.unread },
            generatedAt: (/* @__PURE__ */ new Date()).toISOString(),
            cached: false
          };
        }
        const [
          offeringRows,
          sessionStats,
          draftSessions,
          assessmentStats,
          ungradedStats,
          enrolmentCounts,
          attendanceBatch,
          recentAudit,
          recentAnnouncements,
          unread
        ] = await Promise.all([
          CourseOfferingModel2.find({ _id: { $in: offeringIds } }).populate("courseId", "code title credits").populate("sectionId", "code name").populate("batchId", "code name admissionYear").populate("termId", "code name").lean(),
          AttendanceSessionModel2.aggregate([
            { $match: { courseOfferingId: { $in: offeringIds.map((id) => new Types.ObjectId(id)) } } },
            {
              $group: {
                _id: { offering: "$courseOfferingId", state: "$submissionState", status: "$status" },
                count: { $sum: 1 },
                lastDate: { $max: "$date" }
              }
            }
          ]),
          AttendanceSessionModel2.find({
            courseOfferingId: { $in: offeringIds },
            submissionState: "draft",
            status: "held",
            date: { $gte: todayStart }
          }).sort({ date: 1 }).limit(50).lean(),
          AssessmentDefinitionModel2.aggregate([
            { $match: { courseOfferingId: { $in: offeringIds.map((id) => new Types.ObjectId(id)) }, state: { $ne: "archived" } } },
            { $group: { _id: { offering: "$courseOfferingId", state: "$state" }, count: { $sum: 1 } } }
          ]),
          AssessmentResultModel2.aggregate([
            {
              $match: {
                courseOfferingId: { $in: offeringIds.map((id) => new Types.ObjectId(id)) },
                status: "not_graded"
              }
            },
            { $group: { _id: "$assessmentId", ungraded: { $sum: 1 } } }
          ]),
          EnrolmentModel2.aggregate([
            { $match: { courseOfferingId: { $in: offeringIds.map((id) => new Types.ObjectId(id)) }, status: "active" } },
            { $group: { _id: "$courseOfferingId", count: { $sum: 1 } } }
          ]),
          attendanceSummary.summariseManyOfferings(offeringIds),
          AuditLogModel2.find({ actorUserId: principal.userId }).sort({ at: -1 }).limit(10).lean(),
          announcements.recentForViewer(principal, 5),
          notifications.unreadCount(principal.userId)
        ]);
        const offeringById = new Map(offeringRows.map((row) => [toId(row._id), row]));
        const enrolmentCountByOffering = new Map(
          enrolmentCounts.map((row) => [toId(row._id), row.count])
        );
        const attendanceByOffering = new Map(
          attendanceBatch.map((row) => [row.courseOfferingId, row])
        );
        const sessionAggregate = /* @__PURE__ */ new Map();
        for (const row of sessionStats) {
          const key = toId(row._id.offering);
          const entry = sessionAggregate.get(key) ?? { held: 0, draft: 0, lastDate: null };
          if (row._id.status === "held") entry.held += row.count;
          if (row._id.state === "draft" && row._id.status === "held") entry.draft += row.count;
          if (row.lastDate && (!entry.lastDate || row.lastDate > entry.lastDate)) entry.lastDate = row.lastDate;
          sessionAggregate.set(key, entry);
        }
        const assessmentAggregate = /* @__PURE__ */ new Map();
        for (const row of assessmentStats) {
          const key = toId(row._id.offering);
          const entry = assessmentAggregate.get(key) ?? { draft: 0, published: 0, total: 0 };
          entry.total += row.count;
          if (row._id.state === "draft") entry.draft += row.count;
          if (row._id.state === "published") entry.published += row.count;
          assessmentAggregate.set(key, entry);
        }
        const ungradedByAssessment = new Map(ungradedStats.map((row) => [toId(row._id), row.ungraded]));
        const definitionRows = await AssessmentDefinitionModel2.find(
          { courseOfferingId: { $in: offeringIds }, state: { $ne: "archived" } },
          { courseOfferingId: 1, title: 1, type: 1, updatedAt: 1, state: 1 }
        ).sort({ updatedAt: -1 }).lean();
        const incompleteByOffering = /* @__PURE__ */ new Map();
        const draftAssessmentCards = [];
        for (const definition of definitionRows) {
          const ungraded = ungradedByAssessment.get(toId(definition._id)) ?? 0;
          const offeringId = toId(definition.courseOfferingId);
          if (ungraded > 0) {
            incompleteByOffering.set(offeringId, (incompleteByOffering.get(offeringId) ?? 0) + 1);
          }
          if (definition.state === "draft") {
            const offering = offeringById.get(offeringId);
            draftAssessmentCards.push({
              assessmentId: toId(definition._id),
              offeringId,
              courseCode: toId(offering?.courseId?.code ?? ""),
              title: definition.title,
              type: definition.type,
              ungradedCount: ungraded,
              updatedAt: requireIso(definition.updatedAt)
            });
          }
        }
        const cards = offeringIds.map((offeringId) => {
          const offering = offeringById.get(offeringId);
          const course = offering?.courseId;
          const section = offering?.sectionId;
          const offeringTerm = offering?.termId;
          const batchRef = offering?.batchId;
          const sessions = sessionAggregate.get(offeringId) ?? { held: 0, draft: 0, lastDate: null };
          const assessmentCounts = assessmentAggregate.get(offeringId) ?? { draft: 0, published: 0, total: 0 };
          const attendance = attendanceByOffering.get(offeringId);
          const assignment = assignments.find(
            (row) => toId(row.courseOfferingId?._id ?? row.courseOfferingId) === offeringId
          );
          const classOutcome = attendance ? applyPolicy(attendance.totals, attendance.policy) : null;
          const classPercentage = classOutcome && classOutcome.conducted > 0 ? Math.round(classOutcome.attended / classOutcome.conducted * 1e3) / 10 : null;
          return {
            offeringId,
            courseCode: course?.code ?? "",
            courseTitle: course?.title ?? "",
            sectionName: section?.name ?? "",
            batchId: batchRef ? toId(batchRef._id) : null,
            batchName: batchRef?.name ?? "",
            termName: offeringTerm?.name ?? "",
            role: assignment?.role ?? "primary",
            credits: course?.credits ?? 0,
            enrolledStudents: enrolmentCountByOffering.get(offeringId) ?? 0,
            attendance: {
              sessionsHeld: sessions.held,
              draftSessions: sessions.draft,
              lastSessionDate: sessions.lastDate ? requireIso(sessions.lastDate).slice(0, 10) : null,
              pendingSessionIds: draftSessions.filter((session) => toId(session.courseOfferingId) === offeringId).map((session) => toId(session._id))
            },
            assessments: {
              total: assessmentCounts.total,
              draft: assessmentCounts.draft,
              published: assessmentCounts.published,
              incomplete: incompleteByOffering.get(offeringId) ?? 0
            },
            classAttendancePercentage: classPercentage,
            studentsBelowThreshold: attendance ? attendance.students.filter((student2) => student2.outcome.standing === "short").length : 0
          };
        });
        const pendingAttendance = draftSessions.map((session) => {
          const offeringId = toId(session.courseOfferingId);
          const offering = offeringById.get(offeringId);
          return {
            sessionId: toId(session._id),
            offeringId,
            courseCode: offering?.courseId?.code ?? "",
            sectionName: offering?.sectionId?.name ?? "",
            date: requireIso(session.date).slice(0, 10),
            slot: session.slot
          };
        });
        const recentActivity = recentAudit.map((entry) => {
          const action = String(entry.action);
          const kind = action.includes("roster_submitted") ? "attendance_submitted" : action.includes("roster_drafted") ? "attendance_drafted" : action.includes("published") ? "published" : "marks_saved";
          return {
            id: toId(entry._id),
            kind,
            description: entry.resourceLabel ?? action,
            offeringId: null,
            courseCode: null,
            at: requireIso(entry.at)
          };
        });
        const distinctSections = new Set(
          offeringRows.map((row) => toId(row.sectionId?._id ?? row.sectionId))
        ).size;
        return {
          faculty: {
            id: principal.userId,
            fullName: profile.fullName,
            employeeCode: profile.employeeCode,
            photoUrl: profile.photoUrl ?? null
          },
          context: { department: toNamedRef(profile.departmentId), term: term ? toNamedRef(term) : null },
          assignments: cards,
          totals: {
            activeOfferings: cards.length,
            distinctSections,
            enrolledStudents: cards.reduce((sum, card) => sum + card.enrolledStudents, 0),
            pendingAttendanceSessions: pendingAttendance.length,
            draftAssessments: cards.reduce((sum, card) => sum + card.assessments.draft, 0),
            incompleteAssessments: cards.reduce((sum, card) => sum + card.assessments.incomplete, 0),
            studentsBelowThreshold: cards.reduce((sum, card) => sum + card.studentsBelowThreshold, 0)
          },
          pendingAttendance,
          draftAssessments: draftAssessmentCards.slice(0, 20),
          recentActivity,
          announcements: recentAnnouncements,
          notifications: { unread: unread.unread },
          generatedAt: (/* @__PURE__ */ new Date()).toISOString(),
          cached: false
        };
      }
    });
    return { ...result.value, cached: result.source === "cache" };
  }
  async function administrator(_principal) {
    const cacheKey = {
      group: CACHE_GROUPS.dashboards,
      domain: dashboardDomains.administrator
    };
    const result = await deps.cache.getOrLoad(cacheKey, {
      ttlSeconds: 60,
      load: async () => {
        const { UserModel: UserModel2 } = await Promise.resolve().then(() => (init_user_model(), user_model_exports));
        const { StudentProfileModel: StudentProfileModel2 } = await Promise.resolve().then(() => (init_student_profile_model(), student_profile_model_exports));
        const { FacultyProfileModel: FacultyProfileModel2 } = await Promise.resolve().then(() => (init_faculty_profile_model(), faculty_profile_model_exports));
        const { DepartmentModel: DepartmentModel2, ProgrammeModel: ProgrammeModel2, SectionModel: SectionModel2, AcademicTermModel: AcademicTermModel2 } = await Promise.resolve().then(() => (init_academic_model(), academic_model_exports));
        const { CourseModel: CourseModel2, CourseOfferingModel: CourseOfferingModel2 } = await Promise.resolve().then(() => (init_courses(), courses_exports));
        const { AttendanceSessionModel: AttendanceSessionModel2 } = await Promise.resolve().then(() => (init_attendance(), attendance_exports));
        const { AssessmentDefinitionModel: AssessmentDefinitionModel2 } = await Promise.resolve().then(() => (init_assessments(), assessments_exports));
        const { CorrectionRequestModel: CorrectionRequestModel2 } = await Promise.resolve().then(() => (init_corrections(), corrections_exports));
        const jobModelModule = await Promise.resolve().then(() => (init_job_model(), job_model_exports)).catch(() => null);
        const JobModel2 = jobModelModule?.JobModel ?? null;
        const { AuditLogModel: AuditLogModel2 } = await Promise.resolve().then(() => (init_audit(), audit_exports));
        const { AUDIT_ACTION_LABELS: AUDIT_ACTION_LABELS2 } = await Promise.resolve().then(() => (init_dist(), dist_exports));
        const term = await AcademicTermModel2.findOne({ isCurrent: true, status: "active" }).lean();
        const [
          students,
          faculty2,
          departments,
          programmes,
          sections,
          activeOfferings,
          courses,
          pendingCorrections,
          draftAssessments,
          unsubmittedSessions,
          failingJobs,
          shortageCount,
          recentAudit
        ] = await Promise.all([
          StudentProfileModel2.estimatedDocumentCount(),
          FacultyProfileModel2.estimatedDocumentCount(),
          DepartmentModel2.estimatedDocumentCount(),
          ProgrammeModel2.estimatedDocumentCount(),
          SectionModel2.estimatedDocumentCount(),
          CourseOfferingModel2.estimatedDocumentCount(),
          CourseModel2.estimatedDocumentCount(),
          CorrectionRequestModel2.countDocuments({ status: "pending" }),
          AssessmentDefinitionModel2.countDocuments({ state: "draft" }),
          AttendanceSessionModel2.countDocuments({ submissionState: "draft", status: "held" }),
          JobModel2 ? JobModel2.countDocuments({ status: "failed" }) : Promise.resolve(0),
          attendanceSummary.countStudentsBelowThreshold({ termId: term ? toId(term._id) : void 0 }),
          AuditLogModel2.find().sort({ at: -1 }).limit(8).lean()
        ]);
        const institutionAttendance = await attendanceSummary.institutionAttendance({
          termId: term ? toId(term._id) : void 0
        });
        await UserModel2.countDocuments({ status: "invited" });
        return {
          counts: {
            students,
            faculty: faculty2,
            departments,
            programmes,
            sections,
            activeOfferings,
            courses
          },
          term: term ? toNamedRef(term) : null,
          workflow: {
            pendingCorrectionRequests: pendingCorrections,
            draftAssessments,
            unsubmittedAttendanceSessions: unsubmittedSessions,
            failingJobs
          },
          attendance: {
            institutionPercentage: institutionAttendance.percentage,
            studentsBelowThreshold: shortageCount,
            subjectsBelowThreshold: institutionAttendance.subjectsBelowThreshold
          },
          recentAudit: recentAudit.map((entry) => ({
            id: toId(entry._id),
            action: String(entry.action),
            actionLabel: AUDIT_ACTION_LABELS2[entry.action] ?? String(entry.action),
            actorName: entry.actorName ?? null,
            at: requireIso(entry.at),
            resourceType: entry.resourceType
          })),
          generatedAt: (/* @__PURE__ */ new Date()).toISOString(),
          cached: false
        };
      }
    });
    return { ...result.value, cached: result.source === "cache" };
  }
  return { student, faculty, administrator };
}
var init_dashboard_service = __esm({
  "src/modules/dashboard/dashboard.service.ts"() {
    init_dist2();
    init_domains();
    init_app_error();
    init_serialisation();
    init_attendance();
    init_assessments();
    init_announcements();
    init_notifications();
  }
});
function createDashboardRouter(deps) {
  const router = Router();
  const dashboards = createDashboardService(deps);
  router.get(
    "/me/dashboard",
    deps.authenticate,
    deps.requirePermission("attendance:read:self"),
    (request, response, next) => {
      void (async () => {
        try {
          sendSuccess(response, await dashboards.student(principalOf(request)));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/faculty/dashboard",
    deps.authenticate,
    deps.requirePermission("attendance:read:any"),
    (request, response, next) => {
      void (async () => {
        try {
          sendSuccess(response, await dashboards.faculty(principalOf(request)));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/admin/dashboard",
    deps.authenticate,
    deps.requirePermission("report:read"),
    deps.requirePermission("settings:read"),
    (request, response, next) => {
      void (async () => {
        try {
          sendSuccess(response, await dashboards.administrator(principalOf(request)));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  return router;
}
var init_dashboard_routes = __esm({
  "src/modules/dashboard/dashboard.routes.ts"() {
    init_module_deps();
    init_respond();
    init_dashboard_service();
  }
});

// src/modules/dashboard/index.ts
var dashboard_exports = {};
__export(dashboard_exports, {
  createDashboardRouter: () => createDashboardRouter,
  createDashboardService: () => createDashboardService
});
var init_dashboard = __esm({
  "src/modules/dashboard/index.ts"() {
    init_dashboard_routes();
    init_dashboard_service();
  }
});
var MAX_RETAINED_ERRORS, MAX_SAMPLE_ROWS, importRowErrorSchema2, importBatchSchema, ImportBatchModel;
var init_import_batch_model = __esm({
  "src/modules/imports/import-batch.model.ts"() {
    init_dist();
    init_schema_conventions();
    MAX_RETAINED_ERRORS = 500;
    MAX_SAMPLE_ROWS = 20;
    importRowErrorSchema2 = new Schema(
      {
        row: { type: Number, required: true, min: 1 },
        column: { type: String, default: null, maxlength: 64 },
        code: { type: String, required: true, maxlength: 40 },
        message: { type: String, required: true, maxlength: 500 },
        value: { type: String, default: null, maxlength: 200 }
      },
      { _id: false, versionKey: false }
    );
    importBatchSchema = new Schema(
      {
        kind: { type: String, required: true, enum: IMPORT_KINDS },
        fileName: { type: String, required: true, maxlength: 260 },
        fileSizeBytes: { type: Number, required: true, min: 0 },
        status: {
          type: String,
          required: true,
          enum: ["previewed", "committing", "completed", "failed", "expired"],
          default: "previewed"
        },
        totalRows: { type: Number, required: true, default: 0, min: 0 },
        validRows: { type: Number, required: true, default: 0, min: 0 },
        errorRows: { type: Number, required: true, default: 0, min: 0 },
        duplicateRows: { type: Number, required: true, default: 0, min: 0 },
        errorCount: { type: Number, required: true, default: 0, min: 0 },
        detectedColumns: { type: [String], required: true, default: [] },
        missingColumns: { type: [String], required: true, default: [] },
        unknownColumns: { type: [String], required: true, default: [] },
        rowErrors: { type: [importRowErrorSchema2], required: true, default: [] },
        sampleRows: { type: Schema.Types.Mixed, required: true, default: [] },
        stagedRows: { type: Schema.Types.Mixed, required: true, default: [] },
        result: { type: Schema.Types.Mixed, default: null },
        jobId: { type: Schema.Types.ObjectId, ref: "Job", default: null },
        failureReason: { type: String, default: null, maxlength: 1e3 },
        createdByUserId: { type: Schema.Types.ObjectId, ref: "User", default: null },
        expiresAt: { type: Date, required: true }
      },
      baseSchemaOptions
    );
    importBatchSchema.index({ kind: 1, createdAt: -1 }, { name: "kind_created" });
    importBatchSchema.index({ status: 1, expiresAt: 1 }, { name: "status_expiry" });
    importBatchSchema.index({ createdByUserId: 1, createdAt: -1 }, { name: "creator_created" });
    importBatchSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0, name: "ttl_expiry" });
    ImportBatchModel = model(
      "ImportBatch",
      importBatchSchema,
      COLLECTIONS.importBatches
    );
  }
});
function normaliseHeader(raw) {
  return raw.replace(/^\uFEFF/, "").trim().toLowerCase().replace(/[\s-]+/g, "_").replace(/[^a-z0-9_]/g, "");
}
function canonicalHeader(normalised, allowed) {
  if (allowed.includes(normalised)) return normalised;
  const aliased = HEADER_ALIASES[normalised];
  return aliased && allowed.includes(aliased) ? aliased : normalised;
}
function createImportsService(deps) {
  const ttlHours = 24;
  function toRowError(row, column, code, message, value) {
    return {
      row,
      column,
      code,
      message,
      value: value === void 0 || value === null ? null : value.slice(0, 200)
    };
  }
  async function preview(kind, file, actorUserId) {
    if (file.size > MAX_IMPORT_FILE_BYTES) {
      throw new AppError(
        "PAYLOAD_TOO_LARGE",
        `The file is ${Math.round(file.size / 1024)} KB; the limit is ${Math.round(MAX_IMPORT_FILE_BYTES / 1024)} KB`
      );
    }
    const allowedColumns = IMPORT_COLUMN_SPECS[kind] ?? [];
    const requiredColumns = IMPORT_REQUIRED_COLUMNS[kind] ?? [];
    let records;
    try {
      const parsed = parse(file.buffer, {
        columns: (header) => header.map((entry) => canonicalHeader(normaliseHeader(entry), allowedColumns)),
        skip_empty_lines: true,
        trim: true,
        relax_column_count: true,
        bom: true,
        to: MAX_IMPORT_ROWS + 1
      });
      records = parsed;
    } catch (error) {
      throw new AppError(
        "VALIDATION_FAILED",
        `The file could not be read as CSV: ${error instanceof Error ? error.message : "unknown parse error"}`
      );
    }
    if (records.length > MAX_IMPORT_ROWS) {
      throw new AppError(
        "PAYLOAD_TOO_LARGE",
        `The file contains more than ${MAX_IMPORT_ROWS} rows. Split it into smaller files.`
      );
    }
    const detectedColumns = Array.from(
      new Set(records.flatMap((record2) => Object.keys(record2)))
    ).filter((column) => column.length > 0);
    const missingColumns = requiredColumns.filter((column) => !detectedColumns.includes(column));
    const unknownColumns = detectedColumns.filter((column) => !allowedColumns.includes(column));
    const errors = [];
    let errorCount = 0;
    const record = (issue) => {
      errorCount += 1;
      if (errors.length < MAX_RETAINED_ERRORS) errors.push(issue);
    };
    if (missingColumns.length > 0) {
      const created = await stageBatch({
        kind,
        file,
        actorUserId,
        detectedColumns,
        missingColumns,
        unknownColumns,
        records: [],
        validRecords: [],
        duplicateRows: 0,
        errorCount: 1,
        errors: [
          toRowError(
            0,
            null,
            "missing_required",
            `The file is missing required column(s): ${missingColumns.join(", ")}`
          )
        ],
        status: "previewed"
      });
      return serialisePreview(created);
    }
    const references = await resolveReferences(kind, records);
    const seen = /* @__PURE__ */ new Map();
    const uniqueKeyOf = identifierColumnFor(kind);
    const inFileDuplicates = /* @__PURE__ */ new Set();
    const existingIdentifiers = await findExistingIdentifiers(
      uniqueKeyOf,
      records.map((entry) => entry[uniqueKeyOf]).filter((value) => typeof value === "string" && value.length > 0)
    );
    const validRecords = [];
    let duplicateRows = 0;
    records.forEach((entry, index) => {
      const rowNumber = index + 1;
      const normalised = {};
      let rowIsValid = true;
      for (const column of allowedColumns) {
        const raw = entry[column];
        normalised[column] = raw === void 0 || raw === "" ? null : raw.trim();
      }
      for (const column of requiredColumns) {
        if (!normalised[column]) {
          record(toRowError(rowNumber, column, "missing_required", `${column} is required`));
          rowIsValid = false;
        }
      }
      for (const [column, value] of Object.entries(normalised)) {
        if (value !== null && value.length > 300) {
          record(toRowError(rowNumber, column, "too_long", `${column} is longer than 300 characters`));
          rowIsValid = false;
        }
      }
      if (normalised["email"] && !EMAIL_PATTERN.test(normalised["email"])) {
        record(toRowError(rowNumber, "email", "invalid_format", "Not a valid email address", normalised["email"]));
        rowIsValid = false;
      }
      if (normalised["dateOfBirth"] && !DATE_PATTERN.test(normalised["dateOfBirth"])) {
        record(
          toRowError(rowNumber, "dateOfBirth", "invalid_format", "Use the format YYYY-MM-DD", normalised["dateOfBirth"])
        );
        rowIsValid = false;
      }
      if (normalised["admissionYear"]) {
        const year = Number.parseInt(normalised["admissionYear"], 10);
        if (!Number.isFinite(year) || year < 1900 || year > 2200) {
          record(
            toRowError(rowNumber, "admissionYear", "out_of_range", "Admission year must be between 1900 and 2200", normalised["admissionYear"])
          );
          rowIsValid = false;
        }
      }
      const identifier = normalised[uniqueKeyOf];
      if (identifier) {
        const firstSeen = seen.get(identifier);
        if (firstSeen !== void 0) {
          inFileDuplicates.add(rowNumber);
          record(
            toRowError(
              rowNumber,
              uniqueKeyOf,
              "duplicate_in_file",
              `${identifier} also appears on row ${firstSeen}`,
              identifier
            )
          );
          rowIsValid = false;
          duplicateRows += 1;
        } else {
          seen.set(identifier, rowNumber);
        }
        if (existingIdentifiers.has(identifier)) {
          record(
            toRowError(rowNumber, uniqueKeyOf, "duplicate_existing", `${identifier} already exists`, identifier)
          );
          rowIsValid = false;
          duplicateRows += 1;
        }
      }
      for (const [column, value] of Object.entries(normalised)) {
        if (value === null) continue;
        const resolved = references.get(column);
        if (!resolved) continue;
        const match = resolved.get(value.toLowerCase());
        if (!match) {
          record(
            toRowError(rowNumber, column, "unknown_reference", `No record matches ${column} "${value}"`, value)
          );
          rowIsValid = false;
        } else if (match === "ambiguous") {
          record(
            toRowError(rowNumber, column, "ambiguous_reference", `${column} "${value}" matches more than one record`, value)
          );
          rowIsValid = false;
        } else {
          normalised[`${column}Id`] = match;
        }
      }
      if (rowIsValid) validRecords.push(normalised);
    });
    const batch = await stageBatch({
      kind,
      file,
      actorUserId,
      detectedColumns,
      missingColumns,
      unknownColumns,
      records,
      validRecords,
      duplicateRows,
      errorCount,
      errors,
      status: "previewed"
    });
    await deps.audit.record({
      action: "import.previewed",
      resourceType: "ImportBatch",
      resourceId: toId(batch._id),
      resourceLabel: `${kind}: ${file.originalName}`,
      actor: { userId: actorUserId, role: null, name: null },
      changes: [
        { field: "totalRows", before: null, after: records.length },
        { field: "validRows", before: null, after: validRecords.length },
        { field: "errorCount", before: null, after: errorCount }
      ],
      reason: "CSV import validated"
    });
    return serialisePreview(batch);
  }
  async function stageBatch(input) {
    const document = await ImportBatchModel.create({
      kind: input.kind,
      fileName: input.file.originalName.slice(0, 260),
      fileSizeBytes: input.file.size,
      status: input.status,
      totalRows: input.records.length,
      validRows: input.validRecords.length,
      errorRows: input.records.length - input.validRecords.length,
      duplicateRows: input.duplicateRows,
      errorCount: input.errorCount,
      detectedColumns: input.detectedColumns,
      missingColumns: input.missingColumns,
      unknownColumns: input.unknownColumns,
      rowErrors: input.errors,
      sampleRows: input.records.slice(0, MAX_SAMPLE_ROWS).map((values, index) => ({
        row: index + 1,
        values
      })),
      stagedRows: input.validRecords,
      result: null,
      jobId: null,
      failureReason: null,
      createdByUserId: new Types.ObjectId(input.actorUserId),
      expiresAt: new Date(Date.now() + ttlHours * 36e5)
    });
    return document.toObject();
  }
  async function resolveReferences(kind, records) {
    const { ProgrammeModel: ProgrammeModel2, BatchModel: BatchModel2, SectionModel: SectionModel2, DepartmentModel: DepartmentModel2, AcademicTermModel: AcademicTermModel2 } = await Promise.resolve().then(() => (init_academic(), academic_exports));
    const { CourseModel: CourseModel2 } = await Promise.resolve().then(() => (init_courses(), courses_exports));
    const collect = (column) => Array.from(
      new Set(
        records.map((entry) => entry[column]).filter((value) => typeof value === "string" && value.trim().length > 0).map((value) => value.trim())
      )
    );
    const lookups = [];
    if (kind === "students" || kind === "enrolments" || kind === "faculty_assignments") {
      lookups.push({
        column: "programmeCode",
        run: async (codes) => {
          const rows = await ProgrammeModel2.find({ code: { $in: codes } }, { code: 1 }).lean();
          return rows.map((row) => ({ code: row.code, id: toId(row._id) }));
        }
      });
    }
    if (kind === "students") {
      lookups.push({
        column: "batchCode",
        run: async (codes) => {
          const rows = await BatchModel2.find({ code: { $in: codes } }, { code: 1 }).lean();
          return rows.map((row) => ({ code: row.code, id: toId(row._id) }));
        }
      });
    }
    if (kind === "faculty") {
      lookups.push({
        column: "departmentCode",
        run: async (codes) => {
          const rows = await DepartmentModel2.find({ code: { $in: codes } }, { code: 1 }).lean();
          return rows.map((row) => ({ code: row.code, id: toId(row._id) }));
        }
      });
    }
    if (kind === "enrolments" || kind === "faculty_assignments") {
      lookups.push({
        column: "courseCode",
        run: async (codes) => {
          const rows = await CourseModel2.find({ code: { $in: codes } }, { code: 1 }).lean();
          return rows.map((row) => ({ code: row.code, id: toId(row._id) }));
        }
      });
      lookups.push({
        column: "termCode",
        run: async (codes) => {
          const rows = await AcademicTermModel2.find({ code: { $in: codes } }, { code: 1 }).lean();
          return rows.map((row) => ({ code: row.code, id: toId(row._id) }));
        }
      });
    }
    if (kind === "students" || kind === "enrolments" || kind === "faculty_assignments") {
      lookups.push({
        column: "sectionCode",
        run: async (codes) => {
          const rows = await SectionModel2.find({ code: { $in: codes } }, { code: 1 }).lean();
          const grouped = /* @__PURE__ */ new Map();
          for (const row of rows) grouped.set(row.code, (grouped.get(row.code) ?? 0) + 1);
          return rows.map((row) => ({
            code: row.code,
            id: (grouped.get(row.code) ?? 0) > 1 ? "ambiguous" : toId(row._id)
          }));
        }
      });
    }
    const resolved = /* @__PURE__ */ new Map();
    await Promise.all(
      lookups.map(async (lookup) => {
        const codes = collect(lookup.column);
        if (codes.length === 0) return;
        const rows = await lookup.run(codes);
        const map = /* @__PURE__ */ new Map();
        for (const row of rows) map.set(row.code.toLowerCase(), row.id);
        resolved.set(lookup.column, map);
      })
    );
    return resolved;
  }
  async function findExistingIdentifiers(column, values) {
    if (values.length === 0) return /* @__PURE__ */ new Set();
    const unique = Array.from(new Set(values));
    if (column === "enrollmentNumber") {
      const { StudentProfileModel: StudentProfileModel2 } = await Promise.resolve().then(() => (init_users(), users_exports));
      const rows2 = await StudentProfileModel2.find(
        { enrollmentNumber: { $in: unique } },
        { enrollmentNumber: 1 }
      ).lean();
      return new Set(rows2.map((row) => row.enrollmentNumber));
    }
    if (column === "employeeCode") {
      const { FacultyProfileModel: FacultyProfileModel2 } = await Promise.resolve().then(() => (init_users(), users_exports));
      const rows2 = await FacultyProfileModel2.find(
        { employeeCode: { $in: unique } },
        { employeeCode: 1 }
      ).lean();
      return new Set(rows2.map((row) => row.employeeCode));
    }
    const { UserModel: UserModel2 } = await Promise.resolve().then(() => (init_users(), users_exports));
    const rows = await UserModel2.find(
      { email: { $in: unique.map((value) => value.toLowerCase()) } },
      { email: 1 }
    ).lean();
    return new Set(rows.map((row) => String(row.email)));
  }
  async function commit(importId, input, actorUserId) {
    if (!Types.ObjectId.isValid(importId)) throw notFound("Import", importId);
    const batch = await ImportBatchModel.findById(importId);
    if (!batch) throw notFound("Import", importId);
    if (batch.status === "completed") {
      throw conflict("This import has already been applied");
    }
    if (batch.status === "committing") {
      throw conflict("This import is already being applied");
    }
    if (batch.expiresAt.getTime() < Date.now()) {
      throw conflict("This import preview has expired. Upload the file again.");
    }
    if (batch.missingColumns.length > 0) {
      throw new AppError(
        "VALIDATION_FAILED",
        `The file is missing required column(s): ${batch.missingColumns.join(", ")}`
      );
    }
    if (batch.validRows === 0) {
      throw new AppError("VALIDATION_FAILED", "This file contains no rows that can be imported");
    }
    if (batch.errorCount > 0 && !input.skipInvalidRows) {
      throw new AppError(
        "ACADEMIC_RULE_VIOLATION",
        `${batch.errorCount} row(s) failed validation. Fix them, or confirm that you want to skip them.`,
        { details: { errorCount: batch.errorCount, validRows: batch.validRows } }
      );
    }
    const identifierColumn = identifierColumnFor(batch.kind);
    const identifiers = batch.stagedRows.map((row) => row[identifierColumn]).filter((value) => typeof value === "string" && value.length > 0);
    const alreadyExisting = await findExistingIdentifiers(identifierColumn, identifiers);
    const rowsToApply = batch.stagedRows.filter(
      (row) => !alreadyExisting.has(row[identifierColumn] ?? "")
    );
    const skippedExisting = batch.stagedRows.length - rowsToApply.length;
    if (input.dryRun) {
      return serialiseSummary(batch, {
        status: "completed",
        created: 0,
        updated: 0,
        skipped: skippedExisting,
        failed: 0,
        result: { dryRun: true, wouldCreate: rowsToApply.length }
      });
    }
    batch.status = "committing";
    await batch.save();
    try {
      const created = await applyRows(batch.kind, rowsToApply, actorUserId, input);
      const summary = serialiseSummary(batch, {
        status: "completed",
        created: created.created,
        updated: 0,
        skipped: skippedExisting + created.skipped,
        failed: created.failed,
        result: {
          generatedPasswords: created.generatedPasswords.length
        }
      });
      batch.status = "completed";
      batch.result = {
        created: created.created,
        skipped: skippedExisting,
        failed: created.failed
      };
      batch.expiresAt = new Date(Date.now() + 7 * 864e5);
      await batch.save();
      summary.generatedCredentials = created.generatedPasswords.length > 0 ? created.generatedPasswords : void 0;
      await deps.audit.record({
        action: "import.committed",
        resourceType: "ImportBatch",
        resourceId: importId,
        resourceLabel: `${batch.kind}: ${batch.fileName}`,
        actor: { userId: actorUserId, role: null, name: null },
        changes: [
          { field: "created", before: null, after: created.created },
          { field: "skipped", before: null, after: skippedExisting + created.skipped }
        ],
        reason: `Applied a ${batch.kind} import`
      });
      deps.cache.invalidate({ groups: ["users", "structure", "dashboards"] });
      return summary;
    } catch (error) {
      batch.status = "failed";
      batch.failureReason = (error instanceof Error ? error.message : String(error)).slice(0, 1e3);
      await batch.save();
      await deps.audit.record({
        action: "import.failed",
        resourceType: "ImportBatch",
        resourceId: importId,
        resourceLabel: `${batch.kind}: ${batch.fileName}`,
        actor: { userId: actorUserId, role: null, name: null },
        reason: batch.failureReason
      });
      throw error;
    }
  }
  async function applyRows(kind, rows, actorUserId, input) {
    const BATCH_SIZE = 200;
    let created = 0;
    let failed = 0;
    const generatedPasswords = [];
    for (let offset = 0; offset < rows.length; offset += BATCH_SIZE) {
      const slice = rows.slice(offset, offset + BATCH_SIZE);
      try {
        const outcome = await withTransaction(
          deps.mongo,
          async (session) => {
            const { createUsersService: createUsersService2 } = await Promise.resolve().then(() => (init_users(), users_exports));
            const users = createUsersService2(deps);
            let batchCreated = 0;
            for (const row of slice) {
              if (kind === "students") {
                const generatedPassword = input.generatePasswords ? generateTemporaryPassword() : null;
                const result = await users.createStudent(
                  {
                    fullName: row["fullName"] ?? "",
                    email: (row["email"] ?? "").toLowerCase(),
                    enrollmentNumber: row["enrollmentNumber"] ?? "",
                    password: generatedPassword ?? void 0,
                    requirePasswordChange: true,
                    phone: row["phone"] ?? void 0,
                    dateOfBirth: row["dateOfBirth"] ?? void 0,
                    guardianName: row["guardianName"] ?? void 0,
                    guardianPhone: row["guardianPhone"] ?? void 0,
                    admissionYear: Number.parseInt(row["admissionYear"] ?? "2025", 10),
                    programmeId: row["programmeCodeId"] ?? "",
                    batchId: row["batchCodeId"] ?? "",
                    sectionId: row["sectionCodeId"] ?? ""
                  },
                  actorUserId
                );
                void session;
                if (generatedPassword) {
                  generatedPasswords.push({
                    identifier: row["enrollmentNumber"] ?? "",
                    email: result.user.email,
                    temporaryPassword: generatedPassword
                  });
                }
                batchCreated += 1;
              } else if (kind === "faculty") {
                const generatedPassword = input.generatePasswords ? generateTemporaryPassword() : null;
                const result = await users.createFaculty(
                  {
                    fullName: row["fullName"] ?? "",
                    email: (row["email"] ?? "").toLowerCase(),
                    employeeCode: row["employeeCode"] ?? "",
                    password: generatedPassword ?? void 0,
                    requirePasswordChange: true,
                    phone: row["phone"] ?? void 0,
                    designation: row["designation"] ?? void 0,
                    joiningDate: row["joiningDate"] ?? void 0,
                    departmentId: row["departmentCodeId"] ?? ""
                  },
                  actorUserId
                );
                if (generatedPassword) {
                  generatedPasswords.push({
                    identifier: row["employeeCode"] ?? "",
                    email: result.user.email,
                    temporaryPassword: generatedPassword
                  });
                }
                batchCreated += 1;
              } else {
                batchCreated += await applyOfferingRow(deps, kind, row, actorUserId);
              }
            }
            return batchCreated;
          },
          { logger: deps.logger, label: `import:${kind}:${offset}` }
        );
        created += outcome;
      } catch (error) {
        failed += slice.length;
        deps.logger.error(
          { err: error, kind, offset, size: slice.length },
          "an import batch failed; continuing with the remaining rows"
        );
        if (!input.skipInvalidRows) {
          throw referentialIntegrity(
            `Import stopped at row ${offset + 1} because a batch failed: ${error instanceof Error ? error.message : "unknown error"}`
          );
        }
      }
    }
    return { created, skipped: 0, failed, generatedPasswords };
  }
  async function get(importId) {
    if (!Types.ObjectId.isValid(importId)) throw notFound("Import", importId);
    const batch = await ImportBatchModel.findById(importId).lean();
    if (!batch) throw notFound("Import", importId);
    return serialiseSummary(batch, {
      status: batch.status
    });
  }
  async function list(query) {
    const filter = {};
    if (query.kind) filter["kind"] = query.kind;
    if (query.status) filter["status"] = query.status;
    const [rows, total] = await Promise.all([
      ImportBatchModel.find(filter).sort({ createdAt: -1 }).skip((query.page - 1) * query.pageSize).limit(query.pageSize).lean(),
      ImportBatchModel.countDocuments(filter)
    ]);
    return {
      items: rows.map(
        (row) => serialiseSummary(row, {
          status: row.status
        })
      ),
      total
    };
  }
  async function expireStale() {
    const result = await ImportBatchModel.updateMany(
      { status: "previewed", expiresAt: { $lt: /* @__PURE__ */ new Date() } },
      { $set: { status: "expired" } }
    );
    return result.modifiedCount ?? 0;
  }
  function serialisePreview(batch) {
    return {
      importId: toId(batch._id),
      kind: batch.kind,
      fileName: batch.fileName,
      fileSizeBytes: batch.fileSizeBytes,
      totalRows: batch.totalRows,
      validRows: batch.validRows,
      errorRows: batch.errorRows,
      duplicateRows: batch.duplicateRows,
      detectedColumns: batch.detectedColumns,
      missingColumns: batch.missingColumns,
      unknownColumns: batch.unknownColumns,
      errors: batch.rowErrors,
      sample: batch.sampleRows,
      createdAt: requireIso(batch.createdAt),
      expiresAt: requireIso(batch.expiresAt),
      committable: batch.missingColumns.length === 0 && batch.validRows > 0,
      createdBy: null
    };
  }
  function serialiseSummary(batch, override) {
    const result = override.result ?? batch.result ?? {};
    return {
      importId: toId(batch._id),
      kind: batch.kind,
      status: override.status ?? batch.status,
      jobId: batch.jobId ? toId(batch.jobId) : null,
      created: override.created ?? Number(result["created"] ?? 0),
      updated: override.updated ?? Number(result["updated"] ?? 0),
      skipped: override.skipped ?? Number(result["skipped"] ?? 0),
      failed: override.failed ?? Number(result["failed"] ?? 0),
      errorCount: batch.errorCount,
      startedAt: requireIso(batch.createdAt),
      finishedAt: batch.status === "completed" ? requireIso(batch.updatedAt) : null,
      failureReason: batch.failureReason,
      fileName: batch.fileName,
      totalRows: batch.totalRows,
      createdAt: requireIso(batch.createdAt),
      createdBy: null
    };
  }
  return { preview, commit, get, list, expireStale };
}
function identifierColumnFor(kind) {
  if (kind === "faculty") return "employeeCode";
  if (kind === "faculty_assignments") return "employeeCode";
  return "enrollmentNumber";
}
async function applyOfferingRow(deps, kind, row, actorUserId) {
  const { CourseOfferingModel: CourseOfferingModel2 } = await Promise.resolve().then(() => (init_courses(), courses_exports));
  const offering = await CourseOfferingModel2.findOne({
    courseId: row["courseCodeId"],
    termId: row["termCodeId"],
    sectionId: row["sectionCodeId"]
  }).lean();
  if (!offering) return 0;
  if (kind === "enrolments") {
    const { StudentProfileModel: StudentProfileModel2 } = await Promise.resolve().then(() => (init_users(), users_exports));
    const { createEnrolmentsService: createEnrolmentsService2 } = await Promise.resolve().then(() => (init_enrolments(), enrolments_exports));
    const profile2 = await StudentProfileModel2.findOne({
      enrollmentNumber: row["enrollmentNumber"]
    }).lean();
    if (!profile2) return 0;
    const enrolments = createEnrolmentsService2(deps);
    const result = await enrolments.enrol(
      {
        courseOfferingId: toId(offering._id),
        studentUserIds: [toId(profile2.userId)],
        enrollWholeSection: false
      },
      actorUserId
    );
    return result.created;
  }
  const { FacultyProfileModel: FacultyProfileModel2 } = await Promise.resolve().then(() => (init_users(), users_exports));
  const { createAssignmentsService: createAssignmentsService2 } = await Promise.resolve().then(() => (init_assignments(), assignments_exports));
  const profile = await FacultyProfileModel2.findOne({
    employeeCode: row["employeeCode"]
  }).lean();
  if (!profile) return 0;
  const assignments = createAssignmentsService2(deps);
  await assignments.assign(
    {
      courseOfferingId: toId(offering._id),
      facultyUserId: toId(profile.userId),
      role: row["role"] ?? "primary",
      replaceExisting: false
    },
    actorUserId
  );
  return 1;
}
var HEADER_ALIASES, EMAIL_PATTERN, DATE_PATTERN;
var init_imports_service = __esm({
  "src/modules/imports/imports.service.ts"() {
    init_dist();
    init_app_error();
    init_serialisation();
    init_tokens();
    init_mongo();
    init_dist();
    init_import_batch_model();
    HEADER_ALIASES = {
      name: "fullName",
      student_name: "fullName",
      studentname: "fullName",
      faculty_name: "fullName",
      full_name: "fullName",
      email_address: "email",
      mail: "email",
      university_email: "email",
      enrolment_number: "enrollmentNumber",
      enrollment_no: "enrollmentNumber",
      enrolment_no: "enrollmentNumber",
      roll_number: "rollNumber",
      roll_no: "rollNumber",
      program: "programmeCode",
      programme: "programmeCode",
      course_code: "courseCode",
      term: "termCode",
      batch: "batchCode",
      section: "sectionCode",
      department: "departmentCode",
      admission_year: "admissionYear",
      employee_code: "employeeCode",
      mobile: "phone",
      contact: "phone",
      guardian_contact: "guardianPhone",
      dob: "dateOfBirth"
    };
    EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
    DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;
  }
});
function createImportsRouter(deps) {
  const router = Router();
  const imports = createImportsService(deps);
  const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: deps.env.IMPORT_UPLOAD_LIMIT_BYTES, files: 1 },
    fileFilter: (_request, file, callback) => {
      const allowedMime = /* @__PURE__ */ new Set([
        "text/csv",
        "text/plain",
        "application/csv",
        "application/vnd.ms-excel",
        "application/octet-stream"
      ]);
      const extensionOk = /\.(csv|txt)$/i.test(file.originalname);
      if (!allowedMime.has(file.mimetype) && !extensionOk) {
        callback(unsupportedMediaType("a CSV file"));
        return;
      }
      callback(null, true);
    }
  });
  function parseKind(request) {
    const kind = String(request.params["kind"] ?? "");
    if (!IMPORT_KINDS.includes(kind)) {
      throw new AppError("VALIDATION_FAILED", `Unknown import kind "${kind}"`, {
        issues: [{ path: "kind", code: "invalid_enum_value", message: `Expected one of ${IMPORT_KINDS.join(", ")}` }]
      });
    }
    return kind;
  }
  router.post(
    "/admin/imports/:kind/preview",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("user:import"),
    upload.single("file"),
    (request, response, next) => {
      void (async () => {
        try {
          const kind = parseKind(request);
          if (!request.file) {
            throw new AppError("VALIDATION_FAILED", "Attach a CSV file in the `file` field", {
              issues: [{ path: "file", code: "required", message: "Required" }]
            });
          }
          const preview = await imports.preview(
            kind,
            {
              buffer: request.file.buffer,
              originalName: request.file.originalname,
              size: request.file.size
            },
            principalOf(request).userId
          );
          sendCreated(response, preview);
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/admin/imports/:id/commit",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("user:import"),
    deps.idempotency,
    validateParams(idParamSchema),
    validateBody(importCommitRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const input = bodyOf(request);
          const summary = await imports.commit(id, input, principalOf(request).userId);
          sendSuccess(response, summary);
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/admin/imports",
    deps.authenticate,
    deps.requirePermission("user:import"),
    validateQuery(listImportsQuerySchema),
    (request, response, next) => {
      void (async () => {
        try {
          const query = queryOf(request);
          const page = await imports.list(query);
          sendPaginated(
            response,
            page.items,
            {
              page: query.page,
              pageSize: query.pageSize,
              total: page.total,
              totalPages: page.total === 0 ? 1 : Math.ceil(page.total / query.pageSize),
              hasNextPage: query.page * query.pageSize < page.total,
              hasPreviousPage: query.page > 1
            }
          );
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/admin/imports/:id",
    deps.authenticate,
    deps.requirePermission("user:import"),
    validateParams(idParamSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          sendSuccess(response, await imports.get(id));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  return router;
}
var init_imports_routes = __esm({
  "src/modules/imports/imports.routes.ts"() {
    init_dist();
    init_module_deps();
    init_validate();
    init_respond();
    init_app_error();
    init_imports_service();
  }
});

// src/modules/imports/index.ts
var imports_exports = {};
__export(imports_exports, {
  ImportBatchModel: () => ImportBatchModel,
  MAX_RETAINED_ERRORS: () => MAX_RETAINED_ERRORS,
  MAX_SAMPLE_ROWS: () => MAX_SAMPLE_ROWS,
  createImportsRouter: () => createImportsRouter,
  createImportsService: () => createImportsService,
  normaliseHeader: () => normaliseHeader
});
var init_imports = __esm({
  "src/modules/imports/index.ts"() {
    init_imports_routes();
    init_imports_service();
    init_import_batch_model();
  }
});
function backoffDelayMs(attempts, baseMs = 3e4, capMs = 30 * 6e4) {
  const exponential = Math.min(capMs, baseMs * 2 ** Math.max(0, attempts - 1));
  const jitter = exponential * 0.2 * (Math.random() * 2 - 1);
  return Math.max(1e3, Math.round(exponential + jitter));
}
function isTerminalFailure(attempts, maxAttempts) {
  return attempts >= maxAttempts;
}
function createJobsService(deps) {
  function toDto(document) {
    return {
      id: toId(document._id),
      type: document.type,
      status: document.status,
      priority: document.priority,
      progress: document.progress,
      attempts: document.attempts,
      maxAttempts: document.maxAttempts,
      runAt: requireIso(document.runAt),
      startedAt: toIsoOrNull(document.startedAt),
      finishedAt: toIsoOrNull(document.finishedAt),
      lastError: document.lastError,
      failureCode: document.failureCode,
      createdBy: toUserRef({ _id: document.createdByUserId }),
      requestId: document.requestId,
      payloadSummary: document.payloadSummary ?? {},
      resultSummary: document.resultSummary,
      createdAt: requireIso(document.createdAt),
      updatedAt: requireIso(document.updatedAt)
    };
  }
  function toIsoOrNull(value) {
    return value ? requireIso(value) : null;
  }
  async function enqueue(input) {
    const document = {
      type: input.type,
      status: "queued",
      priority: input.priority ?? 0,
      progress: 0,
      attempts: 0,
      maxAttempts: input.maxAttempts ?? deps.env.JOBS_MAX_ATTEMPTS ?? DEFAULT_JOB_MAX_ATTEMPTS,
      runAt: input.runAt ?? /* @__PURE__ */ new Date(),
      startedAt: null,
      finishedAt: null,
      lastError: null,
      failureCode: null,
      createdByUserId: input.createdByUserId ?? null,
      requestId: input.requestId ?? null,
      payload: input.payload,
      payloadSummary: input.payloadSummary ?? {},
      resultSummary: null,
      leaseOwner: null,
      leaseExpiresAt: null,
      dedupeKey: input.dedupeKey ?? null
    };
    try {
      const created = await JobModel.create(document);
      return { id: toId(created._id), coalesced: false };
    } catch (error) {
      if (isDuplicateKey(error) && input.dedupeKey) {
        const existing = await JobModel.findOne({
          dedupeKey: input.dedupeKey,
          status: { $in: ["queued", "running"] }
        }).lean();
        if (existing) return { id: toId(existing._id), coalesced: true };
      }
      throw error;
    }
  }
  async function claimNext(leaseOwner, leaseMs) {
    const now = /* @__PURE__ */ new Date();
    const claimed = await JobModel.findOneAndUpdate(
      { status: "queued", runAt: { $lte: now } },
      {
        $set: {
          status: "running",
          leaseOwner,
          leaseExpiresAt: new Date(now.getTime() + leaseMs),
          startedAt: now
        },
        $inc: { attempts: 1 }
      },
      {
        sort: { priority: -1, runAt: 1 },
        new: true
      }
    ).lean();
    return claimed ?? null;
  }
  async function complete(jobId, resultSummary) {
    await JobModel.updateOne(
      { _id: jobId },
      {
        $set: {
          status: "succeeded",
          finishedAt: /* @__PURE__ */ new Date(),
          progress: 100,
          resultSummary,
          leaseOwner: null,
          leaseExpiresAt: null,
          lastError: null,
          failureCode: null
        }
      }
    );
  }
  async function fail(jobId, error, failureCode) {
    const current = await JobModel.findById(jobId).lean();
    if (!current) return { willRetry: false, attempts: 0 };
    const message = (error instanceof Error ? error.message : String(error)).slice(0, 4e3);
    const terminal = isTerminalFailure(current.attempts, current.maxAttempts);
    if (terminal) {
      await JobModel.updateOne(
        { _id: jobId },
        {
          $set: {
            status: "failed",
            finishedAt: /* @__PURE__ */ new Date(),
            lastError: message,
            failureCode: failureCode ?? "HANDLER_ERROR",
            leaseOwner: null,
            leaseExpiresAt: null
          }
        }
      );
      deps.logger.error(
        { jobId, type: current.type, attempts: current.attempts, err: error },
        "background job failed permanently"
      );
      return { willRetry: false, attempts: current.attempts };
    }
    await JobModel.updateOne(
      { _id: jobId },
      {
        $set: {
          status: "queued",
          runAt: new Date(Date.now() + backoffDelayMs(current.attempts)),
          lastError: message,
          failureCode: failureCode ?? "HANDLER_ERROR",
          leaseOwner: null,
          leaseExpiresAt: null
        }
      }
    );
    deps.logger.warn(
      { jobId, type: current.type, attempts: current.attempts, maxAttempts: current.maxAttempts },
      "background job failed; retry scheduled with backoff"
    );
    return { willRetry: true, attempts: current.attempts };
  }
  async function updateProgress(jobId, progress) {
    await JobModel.updateOne(
      { _id: jobId },
      { $set: { progress: Math.max(0, Math.min(100, Math.round(progress))) } }
    );
  }
  async function recoverStaleLeases() {
    const now = /* @__PURE__ */ new Date();
    const stale = await JobModel.find({
      status: "running",
      leaseExpiresAt: { $lt: now }
    }).lean();
    let recovered = 0;
    for (const job of stale) {
      if (isTerminalFailure(job.attempts, job.maxAttempts)) {
        await JobModel.updateOne(
          { _id: job._id },
          {
            $set: {
              status: "failed",
              finishedAt: now,
              failureCode: "LEASE_EXPIRED",
              lastError: "The worker holding this job stopped responding and the attempt budget is exhausted",
              leaseOwner: null,
              leaseExpiresAt: null
            }
          }
        );
      } else {
        await JobModel.updateOne(
          { _id: job._id },
          {
            $set: {
              status: "queued",
              runAt: now,
              failureCode: "LEASE_EXPIRED",
              lastError: "The worker holding this job stopped responding; requeued",
              leaseOwner: null,
              leaseExpiresAt: null
            }
          }
        );
        recovered += 1;
      }
    }
    if (stale.length > 0) {
      deps.logger.warn({ stale: stale.length, recovered }, "recovered jobs with expired leases");
    }
    return recovered;
  }
  async function get(jobId) {
    if (!Types.ObjectId.isValid(jobId)) throw notFound("Job", jobId);
    const document = await JobModel.findById(jobId).lean();
    if (!document) throw notFound("Job", jobId);
    return toDto(document);
  }
  async function list(query) {
    const filter = {};
    if (query.type) filter.type = query.type;
    if (query.status) filter.status = query.status;
    if (query.failedOnly) filter.status = "failed";
    if (query.search) {
      const term = query.search.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").slice(0, 120);
      filter.lastError = { $regex: term, $options: "i" };
    }
    const sortField = query.sortBy === "runAt" ? "runAt" : query.sortBy === "priority" ? "priority" : "createdAt";
    const direction = query.sortDir === "asc" ? 1 : -1;
    const skip = (query.page - 1) * query.pageSize;
    const [rows, total] = await Promise.all([
      JobModel.find(filter).sort({ [sortField]: direction, _id: -1 }).skip(skip).limit(query.pageSize).lean(),
      JobModel.countDocuments(filter)
    ]);
    return {
      data: rows.map((row) => toDto(row)),
      meta: { pagination: buildPaginationMeta(query.page, query.pageSize, total) }
    };
  }
  async function retry(jobId, input, actorUserId) {
    const job = await JobModel.findById(jobId);
    if (!job) throw notFound("Job", jobId);
    if (job.status === "queued" || job.status === "running") {
      throw invalidStateTransition(
        `This job is ${job.status}. Only a finished job can be retried.`
      );
    }
    job.status = "queued";
    job.runAt = /* @__PURE__ */ new Date();
    job.progress = 0;
    job.startedAt = null;
    job.finishedAt = null;
    job.leaseOwner = null;
    job.leaseExpiresAt = null;
    if (input.resetAttempts) job.attempts = 0;
    await job.save();
    await deps.audit.record({
      action: "job.retried",
      resourceType: "Job",
      resourceId: jobId,
      resourceLabel: job.type,
      actor: { userId: actorUserId, role: null, name: null },
      changes: [{ field: "status", before: "failed", after: "queued" }],
      reason: input.reason
    });
    return toDto(job.toObject());
  }
  async function cancel(jobId, actorUserId) {
    const job = await JobModel.findById(jobId);
    if (!job) throw notFound("Job", jobId);
    if (job.status === "succeeded" || job.status === "cancelled") {
      throw conflict(`This job is already ${job.status}`);
    }
    const previous = job.status;
    job.status = "cancelled";
    job.finishedAt = /* @__PURE__ */ new Date();
    job.leaseOwner = null;
    job.leaseExpiresAt = null;
    await job.save();
    await deps.audit.record({
      action: "job.cancelled",
      resourceType: "Job",
      resourceId: jobId,
      resourceLabel: job.type,
      actor: { userId: actorUserId, role: null, name: null },
      changes: [{ field: "status", before: previous, after: "cancelled" }],
      reason: "Cancelled by administrator"
    });
    return toDto(job.toObject());
  }
  async function queueHealth() {
    const [queued, running, failed, oldest] = await Promise.all([
      JobModel.countDocuments({ status: "queued" }),
      JobModel.countDocuments({ status: "running" }),
      JobModel.countDocuments({ status: "failed" }),
      JobModel.findOne({ status: "queued" }).sort({ runAt: 1 }).select("runAt").lean()
    ]);
    return {
      queued,
      running,
      failed,
      oldestQueuedAt: oldest?.runAt ? requireIso(oldest.runAt) : null,
      transport: deps.env.JOBS_INLINE ? "inline" : "redis",
      workerLastSeenAt: running > 0 ? (/* @__PURE__ */ new Date()).toISOString() : null
    };
  }
  async function pruneOldJobs(retentionDays) {
    if (retentionDays <= 0) return 0;
    const cutoff = new Date(Date.now() - retentionDays * 864e5);
    const result = await JobModel.deleteMany({
      status: { $in: ["succeeded", "failed", "cancelled"] },
      finishedAt: { $lt: cutoff }
    });
    return result.deletedCount ?? 0;
  }
  return {
    enqueue,
    claimNext,
    complete,
    fail,
    updateProgress,
    recoverStaleLeases,
    get,
    list,
    retry,
    cancel,
    queueHealth,
    pruneOldJobs,
    toDto
  };
}
function isDuplicateKey(error) {
  return typeof error === "object" && error !== null && error.code === 11e3;
}
var init_jobs_service = __esm({
  "src/modules/jobs/jobs.service.ts"() {
    init_dist();
    init_app_error();
    init_serialisation();
    init_job_model();
  }
});
function createJobsRouter(deps) {
  const router = Router();
  const jobs = createJobsService(deps);
  router.get(
    "/admin/jobs",
    deps.authenticate,
    deps.requirePermission("job:read"),
    validateQuery(listJobsQuerySchema),
    (request, response, next) => {
      void (async () => {
        try {
          const query = queryOf(request);
          const page = await jobs.list(query);
          sendPaginated(response, page.data, page.meta.pagination);
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/admin/jobs/health",
    deps.authenticate,
    deps.requirePermission("job:read"),
    (_request, response, next) => {
      void (async () => {
        try {
          const health = await jobs.queueHealth();
          sendSuccess(response, health);
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/admin/jobs/:id",
    deps.authenticate,
    deps.requirePermission("job:read"),
    validateParams(idParamSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          sendSuccess(response, await jobs.get(id));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/admin/jobs/:id/retry",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("job:manage"),
    validateParams(idParamSchema),
    validateBody(retryJobRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          const input = bodyOf(request);
          sendSuccess(response, await jobs.retry(id, input, principalOf(request).userId));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/admin/jobs/:id/cancel",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("job:manage"),
    validateParams(idParamSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          sendSuccess(response, await jobs.cancel(id, principalOf(request).userId));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  return router;
}
var init_jobs_routes = __esm({
  "src/modules/jobs/jobs.routes.ts"() {
    init_dist();
    init_module_deps();
    init_validate();
    init_respond();
    init_jobs_service();
  }
});
function createJobRunner(deps, handlers, options) {
  const { jobs } = options;
  const leaseOwner = options.leaseOwner ?? `${deps.env.SERVICE_NAME}:${process.pid}:${randomUUID().slice(0, 8)}`;
  const transport = options.transport ?? (deps.env.JOBS_INLINE ? "inline" : "redis");
  const concurrency = Math.max(1, deps.env.JOBS_CONCURRENCY);
  const pollIntervalMs = deps.env.JOBS_POLL_INTERVAL_MS;
  const leaseMs = deps.env.JOBS_LEASE_MS;
  let running = false;
  let timer = null;
  let inFlight = 0;
  const drainWaiters = [];
  const signalKey = `${deps.env.REDIS_KEY_PREFIX}:jobs:signal`;
  async function redisNotify() {
    if (transport !== "redis") return;
    try {
      await deps.cache.constructor;
      const store = deps.cache.store;
      if (!store?.available) return;
      await deps.cache.store.set(signalKey, String(Date.now()), 60);
    } catch (error) {
      deps.logger.debug({ err: error }, "job wake-up signal failed; falling back to polling");
    }
  }
  async function processOne() {
    const job = await jobs.claimNext(leaseOwner, leaseMs);
    if (!job) return false;
    const jobId = toId(job._id);
    const handler = handlers[job.type];
    if (!handler) {
      await jobs.fail(jobId, new Error(`No handler is registered for job type "${job.type}"`), "NO_HANDLER");
      deps.metrics.recordJobProcessed({ type: job.type, status: "failed" });
      return true;
    }
    const context = {
      deps,
      jobId,
      async reportProgress(progress) {
        try {
          await jobs.updateProgress(jobId, progress);
        } catch (error) {
          deps.logger.debug({ err: error, jobId }, "failed to record job progress");
        }
      }
    };
    try {
      const result = await handler(job.payload ?? {}, context);
      await jobs.complete(jobId, result);
      deps.metrics.recordJobProcessed({ type: job.type, status: "succeeded" });
      deps.logger.info({ jobId, type: job.type, attempts: job.attempts }, "job completed");
    } catch (error) {
      const outcome = await jobs.fail(jobId, error);
      deps.metrics.recordJobProcessed({
        type: job.type,
        status: outcome.willRetry ? "retried" : "failed"
      });
    }
    return true;
  }
  async function tick() {
    let processedAny = false;
    while (inFlight < concurrency) {
      inFlight += 1;
      let claimed = false;
      try {
        claimed = await processOne();
      } catch (error) {
        deps.logger.error({ err: error }, "job claim failed; will retry on the next tick");
      } finally {
        inFlight -= 1;
        if (inFlight === 0) {
          for (const resolve of drainWaiters.splice(0)) resolve();
        }
      }
      if (!claimed) break;
      processedAny = true;
    }
    return processedAny;
  }
  function schedule() {
    if (!running) return;
    timer = setTimeout(() => {
      void (async () => {
        try {
          await tick();
        } finally {
          schedule();
        }
      })();
    }, pollIntervalMs);
    timer.unref?.();
  }
  return {
    get isRunning() {
      return running;
    },
    start() {
      if (running) return;
      if (!deps.env.JOBS_ENABLED) {
        deps.logger.warn("job runner not started: JOBS_ENABLED is false");
        return;
      }
      running = true;
      deps.logger.info(
        { transport, concurrency, pollIntervalMs, leaseOwner },
        "job runner started"
      );
      schedule();
    },
    async stop() {
      running = false;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      if (inFlight > 0) {
        await new Promise((resolve) => drainWaiters.push(resolve));
      }
      deps.logger.info("job runner stopped");
    },
    tick,
    notify: redisNotify
  };
}
var init_queue = __esm({
  "src/modules/jobs/queue.ts"() {
    init_serialisation();
  }
});
function createJobHandlers(dependencies) {
  const { deps, jobs, notifications, reports, imports } = dependencies;
  const cacheReconciliation = async (payload, context) => {
    const { CourseOfferingModel: CourseOfferingModel2 } = await Promise.resolve().then(() => (init_course_offering_model(), course_offering_model_exports));
    const { EnrolmentModel: EnrolmentModel2 } = await Promise.resolve().then(() => (init_enrolment_model(), enrolment_model_exports));
    const offeringId = typeof payload["courseOfferingId"] === "string" ? payload["courseOfferingId"] : null;
    const filter = offeringId && Types.ObjectId.isValid(offeringId) ? { _id: new Types.ObjectId(offeringId) } : { status: "active" };
    const offerings = await CourseOfferingModel2.find(filter, { enrolledCount: 1 }).lean();
    if (offerings.length === 0) {
      return { checked: 0, corrected: 0, note: "No offerings matched the scope" };
    }
    const counts = await EnrolmentModel2.aggregate([
      {
        $match: {
          courseOfferingId: { $in: offerings.map((offering) => offering._id) },
          status: "active"
        }
      },
      { $group: { _id: "$courseOfferingId", count: { $sum: 1 } } }
    ]);
    const actual = new Map(counts.map((row) => [String(row._id), row.count]));
    const corrections = [];
    for (const offering of offerings) {
      const expected = actual.get(String(offering._id)) ?? 0;
      const stored = offering.enrolledCount ?? 0;
      if (expected !== stored) {
        corrections.push({ offeringId: String(offering._id), before: stored, after: expected });
      }
    }
    if (corrections.length > 0) {
      await CourseOfferingModel2.bulkWrite(
        corrections.map((correction) => ({
          updateOne: {
            filter: { _id: correction.offeringId },
            update: { $set: { enrolledCount: correction.after } }
          }
        })),
        { ordered: false }
      );
      deps.logger.warn(
        { corrected: corrections.length, sample: corrections.slice(0, 5) },
        "reconciled drifted enrolment counters"
      );
    }
    await context.reportProgress(100);
    return { checked: offerings.length, corrected: corrections.length };
  };
  const attendanceShortageScan = async (payload, context) => {
    const { StudentProfileModel: StudentProfileModel2 } = await Promise.resolve().then(() => (init_student_profile_model(), student_profile_model_exports));
    const { EnrolmentModel: EnrolmentModel2 } = await Promise.resolve().then(() => (init_enrolment_model(), enrolment_model_exports));
    const { AttendanceRecordModel: AttendanceRecordModel2 } = await Promise.resolve().then(() => (init_attendance_record_model(), attendance_record_model_exports));
    const { AttendanceSessionModel: AttendanceSessionModel2 } = await Promise.resolve().then(() => (init_attendance_session_model(), attendance_session_model_exports));
    const { applyPolicy: applyPolicy2 } = await Promise.resolve().then(() => (init_dist2(), dist_exports2));
    const termId = typeof payload["termId"] === "string" ? payload["termId"] : null;
    const institutionPolicy = await deps.settings.resolveAttendancePolicy({});
    const offeringIds = (await EnrolmentModel2.aggregate([
      { $match: termId ? { termId, status: "active" } : { status: "active" } },
      { $group: { _id: "$courseOfferingId" } }
    ])).map((row) => row._id);
    if (offeringIds.length === 0) {
      return { offerings: 0, shortfalls: 0, notified: 0 };
    }
    await context.reportProgress(10);
    const tallies = await AttendanceRecordModel2.aggregate([
      { $match: { courseOfferingId: { $in: offeringIds } } },
      {
        $lookup: {
          from: "attendance_sessions",
          localField: "sessionId",
          foreignField: "_id",
          as: "session",
          pipeline: [
            { $match: { status: "held", submissionState: "submitted" } },
            { $project: { _id: 1 } }
          ]
        }
      },
      { $unwind: "$session" },
      {
        $group: {
          _id: { student: "$studentUserId", offering: "$courseOfferingId" },
          buckets: { $push: { status: "$status", count: 1 } }
        }
      }
    ]);
    await context.reportProgress(50);
    const shortfalls = [];
    for (const row of tallies) {
      const tally = { present: 0, absent: 0, late: 0, excused: 0, cancelled: 0 };
      for (const bucket of row.buckets) {
        const key = bucket.status;
        if (key in tally) tally[key] += bucket.count;
      }
      const outcome = applyPolicy2(tally, institutionPolicy.policy);
      if (outcome.conducted === 0) continue;
      const percentage = outcome.attended / outcome.conducted * 100;
      if (percentage < institutionPolicy.policy.minimumAttendancePercentage) {
        shortfalls.push({
          studentUserId: String(row._id.student),
          offeringId: String(row._id.offering),
          percentage: Math.round(percentage * 10) / 10
        });
      }
    }
    if (shortfalls.length === 0) {
      return { offerings: offeringIds.length, shortfalls: 0, notified: 0 };
    }
    const studentIds = [...new Set(shortfalls.map((entry) => entry.studentUserId))];
    const profiles = await StudentProfileModel2.find(
      { userId: { $in: studentIds } },
      { userId: 1, fullName: 1 }
    ).lean();
    const nameByUser = new Map(profiles.map((profile) => [String(profile.userId), profile.fullName]));
    const settings = await deps.settings.get();
    const { CourseOfferingModel: CourseOfferingModel2 } = await Promise.resolve().then(() => (init_course_offering_model(), course_offering_model_exports));
    const offerings = await CourseOfferingModel2.find(
      { _id: { $in: [...new Set(shortfalls.map((entry) => entry.offeringId))] } },
      { courseId: 1, termId: 1 }
    ).populate("courseId", "code title").lean();
    const labelByOffering = new Map(
      offerings.map((offering) => {
        const course = offering.courseId;
        return [String(offering._id), course?.code ?? course?.title ?? "your subject"];
      })
    );
    const intents = shortfalls.map((entry) => ({
      userIds: [entry.studentUserId],
      type: "attendance_shortage",
      priority: "high",
      title: `Attendance below requirement in ${labelByOffering.get(entry.offeringId) ?? "a subject"}`,
      body: `${settings.attendanceShortageMessage} Your current attendance in this subject is ${entry.percentage}%, against a requirement of ${institutionPolicy.policy.minimumAttendancePercentage}%.`,
      link: `/attendance?offering=${entry.offeringId}`,
      refType: "course_offering",
      refId: entry.offeringId,
      dedupeKey: `shortage:${entry.studentUserId}:${entry.offeringId}:${termId ?? "current"}`
    }));
    let notified = 0;
    for (let index = 0; index < intents.length; index += 200) {
      const result = await notifications.notifyMany(intents.slice(index, index + 200));
      notified += result.inserted;
      await context.reportProgress(50 + Math.round(index / intents.length * 50));
    }
    return {
      offerings: offeringIds.length,
      shortfalls: shortfalls.length,
      notified,
      students: nameByUser.size
    };
  };
  const bulkNotification = async (payload) => {
    const intent = payload["intent"];
    if (!intent || !Array.isArray(intent["userIds"])) {
      return { inserted: 0, note: "No recipients were supplied; nothing to deliver" };
    }
    const result = await notifications.notify(intent);
    return { inserted: result.inserted, recipients: intent["userIds"].length };
  };
  const reportOrExport = async (payload, context) => {
    if (!reports) {
      return {
        generated: false,
        note: "The reports service is not available in this process, so the export was not generated. Re-run the job from a worker that has it wired."
      };
    }
    const result = await reports.exportDataset(payload);
    await context.reportProgress(100);
    return {
      fileName: result.fileName,
      rowCount: result.rowCount,
      bytes: result.csv.length,
      generatedAt: (/* @__PURE__ */ new Date()).toISOString()
    };
  };
  const csvImport = async (payload, context) => {
    const importId = typeof payload["importId"] === "string" ? payload["importId"] : null;
    const actorUserId = typeof payload["actorUserId"] === "string" ? payload["actorUserId"] : null;
    if (!importId || !actorUserId) {
      return { applied: false, note: "The job payload did not identify an import to apply" };
    }
    if (!imports) {
      return {
        applied: false,
        note: "The imports service is not available in this process; the import remains staged."
      };
    }
    const summary = await imports.commit(
      importId,
      {
        skipInvalidRows: payload["skipInvalidRows"] !== false,
        generatePasswords: payload["generatePasswords"] !== false,
        dryRun: payload["dryRun"] === true
      },
      actorUserId
    );
    await context.reportProgress(100);
    return summary;
  };
  const maintenance = async () => {
    const settings = await deps.settings.get();
    const [recovered, prunedJobs, purgedNotifications] = await Promise.all([
      jobs.recoverStaleLeases(),
      jobs.pruneOldJobs(settings.retention.jobRetentionDays),
      notifications.purgeExpired()
    ]);
    return {
      recoveredLeases: recovered,
      prunedJobs,
      purgedNotifications,
      auditRetentionDays: settings.retention.auditLogRetentionDays
    };
  };
  const registry = {
    cache_reconciliation: cacheReconciliation,
    attendance_shortage_scan: attendanceShortageScan,
    bulk_notification: bulkNotification,
    report_generation: reportOrExport,
    data_export: reportOrExport,
    csv_import: csvImport,
    maintenance
  };
  return registry;
}
var init_handlers = __esm({
  "src/modules/jobs/handlers.ts"() {
  }
});

// src/modules/jobs/index.ts
var jobs_exports = {};
__export(jobs_exports, {
  DEFAULT_JOB_MAX_ATTEMPTS: () => DEFAULT_JOB_MAX_ATTEMPTS,
  JobModel: () => JobModel,
  backoffDelayMs: () => backoffDelayMs,
  createJobHandlers: () => createJobHandlers,
  createJobRunner: () => createJobRunner,
  createJobsRouter: () => createJobsRouter,
  createJobsService: () => createJobsService,
  isTerminalFailure: () => isTerminalFailure
});
var init_jobs = __esm({
  "src/modules/jobs/index.ts"() {
    init_jobs_routes();
    init_jobs_service();
    init_job_model();
    init_queue();
    init_handlers();
  }
});

// src/infra/csv.ts
function escapeCsvCell(value) {
  if (value === null || value === void 0) return "";
  let text2;
  if (typeof value === "string") {
    text2 = value;
  } else if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") {
    text2 = String(value);
  } else if (value instanceof Date) {
    text2 = value.toISOString();
  } else {
    throw new TypeError("A CSV cell was given a non-primitive value; a column accessor probably returned a document");
  }
  if (text2.length > 0 && FORMULA_PREFIXES.includes(text2[0])) {
    text2 = `'${text2}`;
  }
  if (/[",\n\r]/.test(text2)) {
    return `"${text2.replace(/"/g, '""')}"`;
  }
  return text2;
}
function toCsvRow(values) {
  return values.map(escapeCsvCell).join(",");
}
function buildCsv(columns, rows, options = {}) {
  const header = toCsvRow(columns.map((column) => column.header));
  const body = rows.map((row) => toCsvRow(columns.map((column) => column.value(row))));
  const bom = options.bom === false ? "" : "\uFEFF";
  return `${bom}${[header, ...body].join("\r\n")}\r
`;
}
function safeFileName2(base, extension = "csv") {
  const cleaned = base.normalize("NFKD").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 80);
  const stamp = (/* @__PURE__ */ new Date()).toISOString().slice(0, 10);
  return `${cleaned.length > 0 ? cleaned : "export"}-${stamp}.${extension}`;
}
var FORMULA_PREFIXES;
var init_csv = __esm({
  "src/infra/csv.ts"() {
    FORMULA_PREFIXES = ["=", "+", "-", "@", "	", "\r"];
  }
});
function createReportsService(deps, injected = {}) {
  const attendanceSummary = injected.attendanceSummary ?? createAttendanceSummaryService(deps);
  const assessments = injected.assessments ?? createAssessmentsService(deps);
  async function assertReportable(principal, offeringId) {
    if (principal.primaryRole === "admin") return;
    await assertInstructorScope(deps, principal, offeringId, {
      allowAnyPermission: "report:read"
    });
  }
  async function courseAttendance(offeringId, principal) {
    await assertReportable(principal, offeringId);
    return attendanceSummary.summariseOffering({ courseOfferingId: offeringId });
  }
  async function courseAssessment(offeringId, principal) {
    await assertReportable(principal, offeringId);
    return assessments.offeringReport(offeringId, principal);
  }
  async function attendanceShortage(query, principal) {
    const { EnrollmentLookup } = await buildShortageScope(deps, principal, query);
    const { AttendanceRecordModel: AttendanceRecordModel2 } = await Promise.resolve().then(() => (init_attendance(), attendance_exports));
    const { StudentProfileModel: StudentProfileModel2 } = await Promise.resolve().then(() => (init_users(), users_exports));
    const { ProgrammeModel: ProgrammeModel2, AcademicTermModel: AcademicTermModel2 } = await Promise.resolve().then(() => (init_academic(), academic_exports));
    const { applyPolicy: applyPolicy2, attendanceRecovery: attendanceRecovery2 } = await Promise.resolve().then(() => (init_dist2(), dist_exports2));
    const termId = query.termId ? new Types.ObjectId(query.termId) : null;
    const term = termId ? await AcademicTermModel2.findById(termId, { code: 1, name: 1 }).lean() : await AcademicTermModel2.findOne({ isCurrent: true, status: "active" }).lean();
    const offeringIds = EnrollmentLookup.offeringIds;
    const policy = (await deps.settings.resolveAttendancePolicy({
      programmeId: query.programmeId ?? null
    })).policy;
    const sessionLookup = {
      $lookup: {
        from: "attendance_sessions",
        localField: "sessionId",
        foreignField: "_id",
        as: "session",
        pipeline: [
          {
            $match: {
              status: "held",
              submissionState: "submitted",
              ...termId ? { termId } : {}
            }
          },
          { $project: { courseOfferingId: 1 } }
        ]
      }
    };
    const tallies = await AttendanceRecordModel2.aggregate([
      { $match: { courseOfferingId: { $in: offeringIds } } },
      sessionLookup,
      { $unwind: "$session" },
      {
        $group: {
          _id: { student: "$studentUserId", offering: "$courseOfferingId" },
          buckets: { $push: { status: "$status", count: 1 } }
        }
      }
    ]);
    const byStudent = /* @__PURE__ */ new Map();
    for (const row of tallies) {
      const studentId = toId(row._id.student);
      const entry = byStudent.get(studentId) ?? {
        tally: { present: 0, absent: 0, late: 0, excused: 0, cancelled: 0 },
        shortSubjects: 0
      };
      const subjectTally = { present: 0, absent: 0, late: 0, excused: 0, cancelled: 0 };
      for (const bucket of row.buckets) {
        const key = bucket.status;
        if (key in subjectTally) {
          subjectTally[key] += bucket.count;
          entry.tally[key] += bucket.count;
        }
      }
      const subjectOutcome = applyPolicy2(subjectTally, policy);
      if (subjectOutcome.conducted > 0 && subjectOutcome.attended / subjectOutcome.conducted * 100 < policy.minimumAttendancePercentage) {
        entry.shortSubjects += 1;
      }
      byStudent.set(studentId, entry);
    }
    const studentIds = [...byStudent.keys()];
    const profiles = await StudentProfileModel2.find(
      { userId: { $in: studentIds } },
      { userId: 1, enrollmentNumber: 1, fullName: 1, programmeId: 1, sectionId: 1 }
    ).populate("programmeId", "code name").populate("sectionId", "code name").lean();
    const profileByUser = new Map(profiles.map((profile) => [toId(profile.userId), profile]));
    const rows = studentIds.map((studentId) => {
      const entry = byStudent.get(studentId);
      if (!entry) return null;
      const outcome = applyPolicy2(entry.tally, policy);
      const profile = profileByUser.get(studentId);
      const percentage = outcome.conducted > 0 ? Math.round(outcome.attended / outcome.conducted * 1e3) / 10 : null;
      return {
        studentUserId: studentId,
        enrollmentNumber: profile?.enrollmentNumber ?? "",
        fullName: profile?.fullName ?? "",
        programme: toNamedRef(profile?.programmeId)?.name ?? null,
        section: toNamedRef(profile?.sectionId)?.name ?? null,
        conducted: outcome.conducted,
        attended: outcome.attended,
        percentage,
        standing: percentage === null ? "no_data" : percentage < policy.minimumAttendancePercentage ? "short" : percentage < policy.minimumAttendancePercentage + policy.shortageWarningMarginPercent ? "warning" : "sufficient",
        classesNeededToRecover: attendanceRecovery2(entry.tally, policy).classesNeededToRecover,
        subjectsBelowThreshold: entry.shortSubjects
      };
    }).filter((row) => row !== null).filter((row) => query.belowThresholdOnly ? row.standing === "short" : true).filter(
      (row) => query.minimumPercentage === void 0 ? true : (row.percentage ?? 0) < query.minimumPercentage
    ).sort(
      (a, b) => (a.percentage ?? 0) - (b.percentage ?? 0) || b.subjectsBelowThreshold - a.subjectsBelowThreshold
    );
    const page = query.page ?? 1;
    const pageSize = query.pageSize ?? 25;
    const start = (page - 1) * pageSize;
    return {
      scope: {
        term: term ? toNamedRef(term) : null,
        programme: null,
        section: null
      },
      policy,
      rows: rows.slice(start, start + pageSize),
      total: rows.length,
      generatedAt: (/* @__PURE__ */ new Date()).toISOString()
    };
  }
  async function exportDataset(input, principal) {
    if (!principal) throw scopeDenied("An export requires an authenticated caller");
    switch (input.dataset) {
      case "attendance_register":
      case "attendance_summary": {
        if (!input.courseOfferingId) {
          throw new AppError("VALIDATION_FAILED", "Select a course offering to export", {
            issues: [{ path: "courseOfferingId", code: "required", message: "Required" }]
          });
        }
        await assertReportable(principal, input.courseOfferingId);
        const report = await attendanceSummary.summariseOffering({
          courseOfferingId: input.courseOfferingId
        });
        if (report.students.length > INLINE_EXPORT_ROW_LIMIT) {
          throw new AppError(
            "ACADEMIC_RULE_VIOLATION",
            `This export covers ${report.students.length} rows, which exceeds the ${INLINE_EXPORT_ROW_LIMIT}-row inline limit. Run it as a background job.`,
            { details: { rowCount: report.students.length, limit: INLINE_EXPORT_ROW_LIMIT, suggestedJob: true } }
          );
        }
        const columns = [
          { header: "Enrolment number", value: (row) => row.enrollmentNumber },
          { header: "Student", value: (row) => row.fullName },
          { header: "Conducted", value: (row) => row.conducted },
          { header: "Present", value: (row) => row.present },
          { header: "Absent", value: (row) => row.absent },
          { header: "Late", value: (row) => row.late },
          { header: "Excused", value: (row) => row.excused },
          { header: "Attendance %", value: (row) => row.percentage ?? "" },
          { header: "Required %", value: (row) => row.requiredPercentage },
          { header: "Standing", value: (row) => row.standing },
          { header: "Classes needed to recover", value: (row) => row.classesNeededToRecover ?? "" }
        ];
        return {
          fileName: safeFileName2(
            `${report.offering.courseCode}-${report.offering.sectionName}-attendance`
          ),
          csv: buildCsv(columns, report.students),
          rowCount: report.students.length
        };
      }
      case "assessment_marks":
      case "internal_totals": {
        if (!input.courseOfferingId) {
          throw new AppError("VALIDATION_FAILED", "Select a course offering to export", {
            issues: [{ path: "courseOfferingId", code: "required", message: "Required" }]
          });
        }
        await assertReportable(principal, input.courseOfferingId);
        const result = await assessments.exportMarks(input.courseOfferingId, principal);
        const rowCount = result.csv.split("\r\n").length - 2;
        if (rowCount > INLINE_EXPORT_ROW_LIMIT) {
          throw new AppError(
            "ACADEMIC_RULE_VIOLATION",
            `This export covers ${rowCount} rows, which exceeds the ${INLINE_EXPORT_ROW_LIMIT}-row inline limit. Run it as a background job.`,
            { details: { rowCount, limit: INLINE_EXPORT_ROW_LIMIT, suggestedJob: true } }
          );
        }
        return { fileName: result.fileName, csv: result.csv, rowCount };
      }
      case "student_roster": {
        const enrolments = createEnrolmentsService(deps);
        const page = await enrolments.list(
          {
            page: 1,
            pageSize: INLINE_EXPORT_ROW_LIMIT + 1,
            sortBy: "createdAt",
            sortDir: "desc",
            courseOfferingId: input.courseOfferingId,
            programmeId: input.programmeId,
            sectionId: input.sectionId,
            termId: input.termId,
            status: "active"
          },
          principal
        );
        if (page.items.length > INLINE_EXPORT_ROW_LIMIT) {
          throw new AppError(
            "ACADEMIC_RULE_VIOLATION",
            `This export exceeds the ${INLINE_EXPORT_ROW_LIMIT}-row inline limit. Run it as a background job.`,
            { details: { limit: INLINE_EXPORT_ROW_LIMIT, suggestedJob: true } }
          );
        }
        const columns = [
          { header: "Enrolment number", value: (row) => row.student.enrollmentNumber },
          { header: "Student", value: (row) => row.student.fullName },
          { header: "Course", value: (row) => row.offering.courseCode },
          { header: "Course title", value: (row) => row.offering.courseTitle },
          { header: "Section", value: (row) => row.offering.sectionName },
          { header: "Term", value: (row) => row.offering.termName },
          { header: "Status", value: (row) => row.status },
          { header: "Enrolled on", value: (row) => requireIso(row.enrolledAt) }
        ];
        return {
          fileName: safeFileName2("student-roster"),
          csv: buildCsv(columns, page.items),
          rowCount: page.items.length
        };
      }
      case "enrolment_list": {
        const enrolments = createEnrolmentsService(deps);
        const page = await enrolments.list(
          {
            page: 1,
            pageSize: INLINE_EXPORT_ROW_LIMIT + 1,
            sortBy: "createdAt",
            sortDir: "desc",
            courseOfferingId: input.courseOfferingId,
            programmeId: input.programmeId,
            sectionId: input.sectionId,
            termId: input.termId
          },
          principal
        );
        const columns = [
          { header: "Enrolment number", value: (row) => row.student.enrollmentNumber },
          { header: "Student", value: (row) => row.student.fullName },
          { header: "Course", value: (row) => row.offering.courseCode },
          { header: "Section", value: (row) => row.offering.sectionName },
          { header: "Term", value: (row) => row.offering.termName },
          { header: "Status", value: (row) => row.status }
        ];
        return {
          fileName: safeFileName2("enrolments"),
          csv: buildCsv(columns, page.items),
          rowCount: page.items.length
        };
      }
      case "audit_log": {
        if (!principal.permissions.includes("audit:read")) throw scopeDenied();
        const { AuditLogModel: AuditLogModel2 } = await Promise.resolve().then(() => (init_audit(), audit_exports));
        const filter = {};
        if (input.from || input.to) {
          const range = {};
          if (input.from) range["$gte"] = /* @__PURE__ */ new Date(`${input.from}T00:00:00.000Z`);
          if (input.to) range["$lte"] = /* @__PURE__ */ new Date(`${input.to}T23:59:59.999Z`);
          filter["at"] = range;
        }
        const rows = await AuditLogModel2.find(filter).sort({ at: -1 }).limit(INLINE_EXPORT_ROW_LIMIT + 1).lean();
        if (rows.length > INLINE_EXPORT_ROW_LIMIT) {
          throw new AppError(
            "ACADEMIC_RULE_VIOLATION",
            `This export exceeds the ${INLINE_EXPORT_ROW_LIMIT}-row inline limit. Run it as a background job.`,
            { details: { limit: INLINE_EXPORT_ROW_LIMIT, suggestedJob: true } }
          );
        }
        const columns = [
          { header: "Timestamp", value: (row) => requireIso(row.at) },
          { header: "Action", value: (row) => row.action },
          { header: "Actor role", value: (row) => row.actorRole ?? "" },
          { header: "Resource type", value: (row) => row.resourceType },
          { header: "Resource", value: (row) => row.resourceLabel ?? "" },
          { header: "Reason", value: (row) => row.reason ?? "" },
          { header: "Request id", value: (row) => row.requestId ?? "" },
          { header: "Changes", value: (row) => JSON.stringify(row.changes ?? []) }
        ];
        return {
          fileName: safeFileName2("audit-log"),
          csv: buildCsv(columns, rows),
          rowCount: rows.length
        };
      }
      default: {
        const unreachable = input.dataset;
        throw new AppError("VALIDATION_FAILED", `Unsupported export dataset: ${String(unreachable)}`);
      }
    }
  }
  return { courseAttendance, courseAssessment, attendanceShortage, exportDataset };
}
async function buildShortageScope(_deps, principal, query) {
  const { CourseOfferingModel: CourseOfferingModel2 } = await Promise.resolve().then(() => (init_courses(), courses_exports));
  const { FacultyAssignmentModel: FacultyAssignmentModel2 } = await Promise.resolve().then(() => (init_assignments(), assignments_exports));
  const filter = { status: "active" };
  if (query.termId) filter["termId"] = new Types.ObjectId(query.termId);
  if (query.programmeId) filter["programmeId"] = new Types.ObjectId(query.programmeId);
  if (query.sectionId) filter["sectionId"] = new Types.ObjectId(query.sectionId);
  if (principal.primaryRole === "admin") {
    if (query.courseOfferingId) filter["_id"] = new Types.ObjectId(query.courseOfferingId);
  } else {
    const assignments = await FacultyAssignmentModel2.find(
      { facultyUserId: principal.userId, isActive: true },
      { courseOfferingId: 1 }
    ).lean();
    const permitted = assignments.map((assignment) => toId(assignment.courseOfferingId));
    if (query.courseOfferingId) {
      if (!permitted.includes(query.courseOfferingId)) {
        return { EnrollmentLookup: { offeringIds: [] } };
      }
      filter["_id"] = new Types.ObjectId(query.courseOfferingId);
    } else {
      if (permitted.length === 0) return { EnrollmentLookup: { offeringIds: [] } };
      filter["_id"] = { $in: permitted.map((id) => new Types.ObjectId(id)) };
    }
  }
  const offerings = await CourseOfferingModel2.find(filter, { _id: 1 }).lean();
  return { EnrollmentLookup: { offeringIds: offerings.map((offering) => offering._id) } };
}
var init_reports_service = __esm({
  "src/modules/reports/reports.service.ts"() {
    init_dist();
    init_app_error();
    init_serialisation();
    init_csv();
    init_authorization_middleware();
    init_attendance();
    init_assessments();
    init_enrolments();
  }
});
function createReportsRouter(deps) {
  const router = Router();
  const reports = createReportsService(deps);
  router.get(
    "/reports/attendance/offering/:id",
    deps.authenticate,
    deps.requirePermission("report:read"),
    validateParams(idParamSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          sendSuccess(response, await reports.courseAttendance(id, principalOf(request)));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/reports/assessment/offering/:id",
    deps.authenticate,
    deps.requirePermission("report:read"),
    validateParams(idParamSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const { id } = request.validated?.params;
          sendSuccess(response, await reports.courseAssessment(id, principalOf(request)));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/reports/attendance/shortages",
    deps.authenticate,
    deps.requirePermission("report:read"),
    validateQuery(listReportsQuerySchema),
    (request, response, next) => {
      void (async () => {
        try {
          const query = queryOf(request);
          const report = await reports.attendanceShortage(
            query,
            principalOf(request)
          );
          sendSuccess(response, report.rows, {
            meta: {
              scope: report.scope,
              policy: report.policy,
              total: report.total,
              generatedAt: report.generatedAt,
              pagination: {
                page: query.page,
                pageSize: query.pageSize,
                total: report.total,
                totalPages: report.total === 0 ? 1 : Math.ceil(report.total / query.pageSize),
                hasNextPage: query.page * query.pageSize < report.total,
                hasPreviousPage: query.page > 1
              }
            }
          });
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/reports/export",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("report:export"),
    validateBody(exportRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const input = bodyOf(request);
          const principal = principalOf(request);
          const result = await reports.exportDataset(input, principal);
          await deps.audit.record({
            action: "data.exported",
            resourceType: "Export",
            resourceId: input.courseOfferingId ?? null,
            resourceLabel: `${input.dataset} (${result.rowCount} rows)`,
            actor: { userId: principal.userId, role: principal.primaryRole, name: null },
            changes: [{ field: "dataset", before: null, after: input.dataset }],
            requestId: getRequestId(request),
            ipAddress: request.ip ?? null,
            userAgent: typeof request.headers["user-agent"] === "string" ? request.headers["user-agent"] : null
          });
          response.setHeader("Content-Type", "text/csv; charset=utf-8");
          response.setHeader(
            "Content-Disposition",
            `attachment; filename="${result.fileName}"`
          );
          response.setHeader("Cache-Control", "no-store");
          response.setHeader("X-Export-Row-Count", String(result.rowCount));
          response.status(200).send(result.csv);
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  return router;
}
var init_reports_routes = __esm({
  "src/modules/reports/reports.routes.ts"() {
    init_dist();
    init_module_deps();
    init_validate();
    init_respond();
    init_request_context();
    init_reports_service();
  }
});

// src/modules/reports/index.ts
var reports_exports = {};
__export(reports_exports, {
  createReportsRouter: () => createReportsRouter,
  createReportsService: () => createReportsService
});
var init_reports = __esm({
  "src/modules/reports/index.ts"() {
    init_reports_routes();
    init_reports_service();
  }
});
function createSettingsRouter(deps) {
  const router = Router();
  const settings = createSettingsService({
    invalidate: (plan) => {
      void deps.cache.invalidate(plan);
    }
  });
  async function resolveScopeLabels(rows) {
    const offeringIds = rows.filter((row) => row.scope === "course_offering" && row.scopeRefId).map((row) => toId(row.scopeRefId));
    const programmeIds = rows.filter((row) => row.scope === "programme" && row.scopeRefId).map((row) => toId(row.scopeRefId));
    const { ProgrammeModel: ProgrammeModel2 } = await Promise.resolve().then(() => (init_academic_model(), academic_model_exports));
    const { CourseOfferingModel: CourseOfferingModel2 } = await Promise.resolve().then(() => (init_course_offering_model(), course_offering_model_exports));
    const [programmes, offerings] = await Promise.all([
      programmeIds.length > 0 ? ProgrammeModel2.find({ _id: { $in: programmeIds } }, { code: 1, name: 1 }).lean() : Promise.resolve([]),
      offeringIds.length > 0 ? CourseOfferingModel2.find({ _id: { $in: offeringIds } }, { courseId: 1, sectionId: 1 }).populate("courseId", "code title").lean() : Promise.resolve([])
    ]);
    const labels = /* @__PURE__ */ new Map();
    for (const programme of programmes) {
      const ref = toNamedRef(programme);
      if (ref) labels.set(`programme:${ref.id}`, ref);
    }
    for (const offering of offerings) {
      const course = offering.courseId;
      const ref = toNamedRef(course);
      if (ref) labels.set(`course_offering:${toId(offering._id)}`, ref);
    }
    return labels;
  }
  function serialisePolicyRow(row, labels) {
    const refId = row.scopeRefId ? toId(row.scopeRefId) : null;
    return {
      id: toId(row._id),
      name: row.name,
      scope: row.scope,
      scopeRefId: refId,
      scopeLabel: refId ? labels.get(`${row.scope}:${refId}`) ?? null : null,
      policy: row.policy,
      status: row.status,
      updatedAt: requireIso(row.updatedAt)
    };
  }
  function serialiseSchemeRow(row, labels) {
    const refId = row.scopeRefId ? toId(row.scopeRefId) : null;
    return {
      id: toId(row._id),
      name: row.name,
      scope: row.scope,
      scopeRefId: refId,
      scopeLabel: refId ? labels.get(`${row.scope}:${refId}`) ?? null : null,
      scheme: row.scheme,
      status: row.status,
      updatedAt: requireIso(row.updatedAt)
    };
  }
  router.get("/settings", deps.authenticate, deps.requirePermission("settings:read"), (request, response, next) => {
    void (async () => {
      try {
        sendSuccess(response, await settings.get());
      } catch (error) {
        next(error);
      }
    })();
  });
  router.patch(
    "/settings",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("settings:manage"),
    validateBody(updateInstitutionalSettingsRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const principal = principalOf(request);
          const patch = bodyOf(request);
          const before = await settings.get();
          const updated = await settings.update(patch, principal.userId);
          await deps.audit.record({
            action: "settings.updated",
            resourceType: "InstitutionalSettings",
            resourceId: null,
            resourceLabel: updated.institution.name,
            actor: { userId: principal.userId, role: principal.primaryRole, name: null },
            changes: diffFields(
              before,
              updated
            ),
            requestId: request.requestId ?? null,
            ipAddress: request.ip ?? null,
            userAgent: typeof request.headers["user-agent"] === "string" ? request.headers["user-agent"] : null
          });
          sendSuccess(response, updated);
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/settings/permissions/catalogue",
    deps.authenticate,
    deps.requirePermission("permission:manage"),
    (_request, response) => {
      sendSuccess(response, {
        groups: PERMISSION_GROUPS.map((group) => ({
          group,
          permissions: PERMISSION_CATALOGUE.filter((entry) => entry.group === group)
        })),
        total: PERMISSION_CATALOGUE.length
      });
    }
  );
  router.patch(
    "/settings/permissions",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("permission:manage"),
    validateBody(updateRolePermissionsRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const principal = principalOf(request);
          const input = bodyOf(
            request
          );
          const before = await settings.get();
          await settings.updateRolePermissions(input.role, input.permissions, principal.userId);
          const updated = await settings.get();
          await deps.audit.record({
            action: "permissions.role_updated",
            resourceType: "RolePermissions",
            resourceId: null,
            resourceLabel: input.role,
            actor: { userId: principal.userId, role: principal.primaryRole, name: null },
            changes: [
              {
                field: `${input.role}.permissions`,
                before: before.permissions[input.role],
                after: updated.permissions[input.role]
              }
            ],
            reason: input.reason,
            requestId: request.requestId ?? null,
            ipAddress: request.ip ?? null,
            userAgent: typeof request.headers["user-agent"] === "string" ? request.headers["user-agent"] : null
          });
          const { UserModel: UserModel2 } = await Promise.resolve().then(() => (init_user_model(), user_model_exports));
          const affected = await UserModel2.find({ roles: input.role }, { _id: 1 }).lean();
          await Promise.all(
            affected.map(
              (user) => UserModel2.updateOne({ _id: user._id }, { $inc: { tokenVersion: 1 } })
            )
          );
          sendSuccess(response, {
            role: input.role,
            permissions: updated.permissions[input.role],
            sessionsRevoked: affected.length
          });
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/settings/attendance-policies",
    deps.authenticate,
    deps.requirePermission("settings:read"),
    (_request, response, next) => {
      void (async () => {
        try {
          const rows = await AttendancePolicyModel.find().sort({ scope: 1, name: 1 }).lean();
          const labels = await resolveScopeLabels(rows);
          sendSuccess(
            response,
            rows.map((row) => serialisePolicyRow(row, labels))
          );
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.put(
    "/settings/attendance-policies",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("settings:manage"),
    validateBody(upsertAttendancePolicyRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const principal = principalOf(request);
          const input = bodyOf(request);
          const existing = await AttendancePolicyModel.findOne({
            scope: input.scope,
            scopeRefId: input.scopeRefId ?? null
          }).lean();
          const saved = await settings.upsertAttendancePolicy(
            input,
            principal.userId
          );
          await deps.audit.record({
            action: "settings.updated",
            resourceType: "AttendancePolicy",
            resourceId: toId(saved._id),
            resourceLabel: input.name,
            actor: { userId: principal.userId, role: principal.primaryRole, name: null },
            changes: diffFields(
              { policy: existing?.policy ?? null, name: existing?.name ?? null },
              { policy: input.policy, name: input.name }
            ),
            requestId: request.requestId ?? null,
            ipAddress: request.ip ?? null,
            userAgent: typeof request.headers["user-agent"] === "string" ? request.headers["user-agent"] : null
          });
          const labels = await resolveScopeLabels([saved]);
          sendSuccess(response, serialisePolicyRow(saved, labels));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/settings/attendance-policies/:id/archive",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("settings:manage"),
    validateParams(idParamSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const principal = principalOf(request);
          const { id } = request.validated?.params;
          const reason = typeof request.body === "object" && request.body !== null ? String(request.body.reason ?? "Archived by administrator") : "Archived by administrator";
          const existing = await AttendancePolicyModel.findById(id).lean();
          if (!existing) throw new Error("not found");
          await settings.archiveAttendancePolicy(id, principal.userId, reason);
          await deps.audit.record({
            action: "settings.updated",
            resourceType: "AttendancePolicy",
            resourceId: id,
            resourceLabel: existing.name,
            actor: { userId: principal.userId, role: principal.primaryRole, name: null },
            changes: [{ field: "status", before: "active", after: "archived" }],
            reason,
            requestId: request.requestId ?? null,
            ipAddress: request.ip ?? null,
            userAgent: typeof request.headers["user-agent"] === "string" ? request.headers["user-agent"] : null
          });
          sendCreated(response, { id, status: "archived" });
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.get(
    "/settings/assessment-schemes",
    deps.authenticate,
    deps.requirePermission("settings:read"),
    (_request, response, next) => {
      void (async () => {
        try {
          const rows = await AssessmentSchemeModel.find().sort({ scope: 1, name: 1 }).lean();
          const labels = await resolveScopeLabels(rows);
          sendSuccess(
            response,
            rows.map((row) => serialiseSchemeRow(row, labels))
          );
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.put(
    "/settings/assessment-schemes",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("settings:manage"),
    validateBody(upsertAssessmentSchemeRequestSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const principal = principalOf(request);
          const input = bodyOf(request);
          const existing = await AssessmentSchemeModel.findOne({
            scope: input.scope,
            scopeRefId: input.scopeRefId ?? null
          }).lean();
          const saved = await settings.upsertAssessmentScheme(
            input,
            principal.userId
          );
          await deps.audit.record({
            action: "settings.updated",
            resourceType: "AssessmentScheme",
            resourceId: toId(saved._id),
            resourceLabel: input.name,
            actor: { userId: principal.userId, role: principal.primaryRole, name: null },
            changes: diffFields(
              { scheme: existing?.scheme ?? null, name: existing?.name ?? null },
              { scheme: input.scheme, name: input.name }
            ),
            requestId: request.requestId ?? null,
            ipAddress: request.ip ?? null,
            userAgent: typeof request.headers["user-agent"] === "string" ? request.headers["user-agent"] : null
          });
          const labels = await resolveScopeLabels([saved]);
          sendSuccess(response, serialiseSchemeRow(saved, labels));
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  router.post(
    "/settings/assessment-schemes/:id/archive",
    deps.requireCsrf,
    deps.authenticate,
    deps.requirePermission("settings:manage"),
    validateParams(idParamSchema),
    (request, response, next) => {
      void (async () => {
        try {
          const principal = principalOf(request);
          const { id } = request.validated?.params;
          const reason = typeof request.body === "object" && request.body !== null ? String(request.body.reason ?? "Archived by administrator") : "Archived by administrator";
          const existing = await AssessmentSchemeModel.findById(id).lean();
          if (!existing) throw new Error("not found");
          await settings.archiveAssessmentScheme(id, principal.userId, reason);
          await deps.audit.record({
            action: "settings.updated",
            resourceType: "AssessmentScheme",
            resourceId: id,
            resourceLabel: existing.name,
            actor: { userId: principal.userId, role: principal.primaryRole, name: null },
            changes: [{ field: "status", before: "active", after: "archived" }],
            reason,
            requestId: request.requestId ?? null,
            ipAddress: request.ip ?? null,
            userAgent: typeof request.headers["user-agent"] === "string" ? request.headers["user-agent"] : null
          });
          sendCreated(response, { id, status: "archived" });
        } catch (error) {
          next(error);
        }
      })();
    }
  );
  return router;
}
var init_settings_routes = __esm({
  "src/modules/settings/settings.routes.ts"() {
    init_dist();
    init_module_deps();
    init_validate();
    init_respond();
    init_audit_service();
    init_serialisation();
    init_settings_service();
    init_settings_model();
  }
});

// src/modules/settings/index.ts
var settings_exports = {};
__export(settings_exports, {
  AssessmentSchemeModel: () => AssessmentSchemeModel,
  AttendancePolicyModel: () => AttendancePolicyModel,
  InstitutionalSettingsModel: () => InstitutionalSettingsModel,
  buildDefaultInstitutionalSettings: () => buildDefaultInstitutionalSettings,
  createSettingsRouter: () => createSettingsRouter,
  createSettingsService: () => createSettingsService,
  serialiseSettings: () => serialiseSettings
});
var init_settings = __esm({
  "src/modules/settings/index.ts"() {
    init_settings_routes();
    init_settings_service();
    init_settings_model();
  }
});

// src/operational.ts
var operational_exports = {};
__export(operational_exports, {
  createOperationalRouters: () => createOperationalRouters
});
async function createOperationalRouters(container) {
  const { deps } = container;
  const mounts = [
    { path: "/", router: createHealthRouter(deps) }
  ];
  const { createAnnouncementsRouter: createAnnouncementsRouter2 } = await Promise.resolve().then(() => (init_announcements(), announcements_exports));
  const { createAuditRouter: createAuditRouter2 } = await Promise.resolve().then(() => (init_audit(), audit_exports));
  const { createCorrectionsRouter: createCorrectionsRouter2 } = await Promise.resolve().then(() => (init_corrections(), corrections_exports));
  const { createDashboardRouter: createDashboardRouter2 } = await Promise.resolve().then(() => (init_dashboard(), dashboard_exports));
  const { createImportsRouter: createImportsRouter2 } = await Promise.resolve().then(() => (init_imports(), imports_exports));
  const { createJobsRouter: createJobsRouter2 } = await Promise.resolve().then(() => (init_jobs(), jobs_exports));
  const { createNotificationsRouter: createNotificationsRouter2 } = await Promise.resolve().then(() => (init_notifications(), notifications_exports));
  const { createReportsRouter: createReportsRouter2 } = await Promise.resolve().then(() => (init_reports(), reports_exports));
  const { createSettingsRouter: createSettingsRouter2 } = await Promise.resolve().then(() => (init_settings(), settings_exports));
  const apiBase = deps.env.API_BASE_PATH;
  mounts.push(
    { path: apiBase, router: createDashboardRouter2(deps) },
    { path: apiBase, router: createReportsRouter2(deps) },
    { path: apiBase, router: createAnnouncementsRouter2(deps) },
    { path: apiBase, router: createNotificationsRouter2(deps) },
    { path: apiBase, router: createCorrectionsRouter2(deps) },
    { path: apiBase, router: createSettingsRouter2(deps) },
    { path: apiBase, router: createAuditRouter2(deps) },
    { path: apiBase, router: createJobsRouter2(deps) },
    { path: apiBase, router: createImportsRouter2(deps) }
  );
  mounts.push({ path: "/", router: createOpenApiRouter(deps) });
  mounts.push({ path: apiBase, router: createOpenApiRouter(deps) });
  return mounts;
}
var init_operational = __esm({
  "src/operational.ts"() {
    init_health();
    init_openapi2();
  }
});

// src/modules/monitoring/monitoring.scheduler.ts
var monitoring_scheduler_exports = {};
__export(monitoring_scheduler_exports, {
  createMonitoringScheduler: () => createMonitoringScheduler
});
function createMonitoringScheduler(input) {
  let task = null;
  let inFlight = false;
  let started = false;
  async function runOnce() {
    if (inFlight) {
      input.logger.debug("attendance monitoring pass still running; skipping this tick");
      return {
        scanned: 0,
        remindersSent: 0,
        digestsSent: 0,
        resolved: 0,
        occurrencesGenerated: 0,
        durationMs: 0
      };
    }
    inFlight = true;
    try {
      const result = await input.service.run();
      input.logger.info(
        { durationMs: result.durationMs, reminders: result.remindersSent },
        "attendance monitoring tick finished"
      );
      return result;
    } catch (error) {
      input.logger.error({ err: error }, "attendance monitoring pass failed");
      throw error;
    } finally {
      inFlight = false;
    }
  }
  return {
    start() {
      if (started) return;
      started = true;
      if (!input.enabled) {
        input.logger.info("attendance monitoring is disabled by configuration; scheduler not started");
        return;
      }
      const expression = input.expression ?? EVERY_FIVE_MINUTES;
      if (!cron.validate(expression)) {
        input.logger.error({ expression }, "invalid cron expression; attendance monitoring not started");
        return;
      }
      task = cron.schedule(expression, () => {
        void runOnce().catch(() => void 0);
      });
      input.logger.info({ expression }, "attendance monitoring scheduled");
      void runOnce().catch(() => void 0);
    },
    stop() {
      if (task) {
        void task.stop();
        task = null;
      }
      started = false;
      input.logger.info("attendance monitoring stopped");
    },
    runOnce,
    isRunning() {
      return inFlight;
    }
  };
}
var EVERY_FIVE_MINUTES;
var init_monitoring_scheduler = __esm({
  "src/modules/monitoring/monitoring.scheduler.ts"() {
    EVERY_FIVE_MINUTES = "*/5 * * * *";
  }
});
config({ path: [".env.local", ".env"], quiet: true });
var { parseEnv: parseEnv2, ConfigurationError: ConfigurationError2 } = await Promise.resolve().then(() => (init_env(), env_exports));
var env;
try {
  env = parseEnv2();
} catch (error) {
  if (error instanceof ConfigurationError2) {
    process.stderr.write(`${error.message}
`);
    process.stderr.write(
      "\nCopy .env.example to .env and fill in the required values, then start again.\n"
    );
    process.exit(1);
  }
  throw error;
}
var { createLogger: createLogger2, serialiseError: serialiseError2 } = await Promise.resolve().then(() => (init_logger(), logger_exports));
var logger = createLogger2(env);
process.on("unhandledRejection", (reason) => {
  logger.error(serialiseError2(reason), "unhandled promise rejection");
});
process.on("uncaughtException", (error) => {
  logger.fatal(serialiseError2(error), "uncaught exception; shutting down");
  process.exit(1);
});
async function main() {
  const { createContainer: createContainer2 } = await Promise.resolve().then(() => (init_container(), container_exports));
  const { createApp: createApp2 } = await Promise.resolve().then(() => (init_app(), app_exports));
  const { createOperationalRouters: createOperationalRouters2 } = await Promise.resolve().then(() => (init_operational(), operational_exports));
  const { createMonitoringScheduler: createMonitoringScheduler2 } = await Promise.resolve().then(() => (init_monitoring_scheduler(), monitoring_scheduler_exports));
  const { createMonitoringService: createMonitoringService2 } = await Promise.resolve().then(() => (init_monitoring_service(), monitoring_service_exports));
  const container = await createContainer2({ env, logger });
  logger.info(
    {
      db: container.deps.mongo.dbName,
      transactions: container.deps.mongo.supportsTransactions,
      cacheEnabled: env.CACHE_ENABLED,
      jobsEnabled: env.JOBS_ENABLED
    },
    "container ready"
  );
  const operationalRouters = await createOperationalRouters2(container);
  const app = createApp2({
    env,
    logger,
    metrics: container.deps.metrics,
    deps: container.deps,
    passwordHasher: container.passwordHasher,
    operationalRouters
  });
  const monitoring = createMonitoringScheduler2({
    service: createMonitoringService2(container.deps),
    logger,
    enabled: monitoringEnabled(env)
  });
  const server = app.listen(env.PORT, env.HOST, () => {
    logger.info({ host: env.HOST, port: env.PORT, basePath: env.API_BASE_PATH }, "api listening");
    monitoring.start();
  });
  server.keepAliveTimeout = 65e3;
  server.headersTimeout = 66e3;
  server.requestTimeout = 0;
  let shuttingDown = false;
  const shutDown = async (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info({ signal }, "shutdown requested");
    const deadline = setTimeout(() => {
      logger.error("graceful shutdown exceeded its deadline; terminating");
      process.exit(1);
    }, 2e4);
    deadline.unref();
    await new Promise((resolve) => {
      server.close(() => resolve());
    });
    logger.info("http server closed");
    try {
      monitoring.stop();
      await container.shutdown();
      logger.info("connections closed");
    } catch (error) {
      logger.error(serialiseError2(error), "error while closing connections");
    }
    clearTimeout(deadline);
    process.exit(0);
  };
  process.on("SIGTERM", () => void shutDown("SIGTERM"));
  process.on("SIGINT", () => void shutDown("SIGINT"));
}
main().catch((error) => {
  logger.fatal(serialiseError2(error), "failed to start the API");
  process.exit(1);
});
function monitoringEnabled(env2) {
  if (env2.NODE_ENV === "test") return false;
  return env2.MONITORING_ENABLED !== false;
}
//# sourceMappingURL=main.js.map
//# sourceMappingURL=main.js.map