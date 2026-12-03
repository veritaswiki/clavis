/**
 * Structural TypeScript contracts matching `varlock/plugin-lib` in Varlock v1.25.x.
 *
 * Kept structural (without ambient global collisions) so `clavis-varlock-plugin`
 * typechecks standalone and interoperates cleanly with any installed `varlock >= 1.22.0`.
 */

export type VarlockResolvedValue =
  | undefined
  | string
  | number
  | boolean
  | RegExp
  | { [key: string]: VarlockResolvedValue }
  | Array<VarlockResolvedValue>;

export interface VarlockErrorOptions {
  tip?: string | string[];
  isWarning?: boolean;
}

export interface VarlockErrorCtor {
  new (message: string, opts?: VarlockErrorOptions): Error;
}

export interface VarlockResolver {
  readonly arrArgs?: Array<VarlockResolver>;
  readonly objArgs?: Record<string, VarlockResolver>;
  readonly isStatic: boolean;
  readonly staticValue: VarlockResolvedValue;
  readonly parent?: { key?: string };
  resolve(): Promise<VarlockResolvedValue>;
}

export type VarlockPluginCacheTtl =
  | string
  | number
  | ((value: unknown) => string | number);

export interface VarlockPluginCache {
  get(key: string): Promise<unknown>;
  getOrSet<T = unknown>(
    key: string,
    ttl: VarlockPluginCacheTtl,
    producer: () => Promise<T> | T,
  ): Promise<T>;
  set(key: string, value: unknown, ttl: string | number): Promise<void>;
  delete(key: string): void;
}

export interface VarlockDataTypeDef {
  name: string;
  typeDescription?: string;
  icon?: string;
  sensitive?: boolean;
  internal?: boolean;
  validate?: (value: string) => Promise<true | undefined | void | Error | Error[]> | true | undefined | void | Error | Error[];
  generatePlaceholder?: (seed: string) => string | undefined;
  docs?: Array<string | { url: string; description: string }>;
}

export interface VarlockRootDecoratorDef<T = unknown> {
  name: string;
  description?: string;
  isFunction?: boolean;
  process?: (decoratorValue: VarlockResolver) => T | Promise<T>;
  execute?: (executeInput: T) => void | Promise<void>;
}

export interface VarlockResolverDef<T = unknown> {
  name: string;
  description?: string;
  label?: string;
  icon?: string;
  impliesSensitive?: boolean;
  argsSchema?: {
    type: 'array' | 'object' | 'mixed';
    arrayExactLength?: number;
    arrayMinLength?: number;
    arrayMaxLength?: number;
    objKeyMinLength?: number;
  };
  process?: (this: VarlockResolver) => T;
  resolve: (
    this: VarlockResolver,
    state: T,
  ) => VarlockResolvedValue | Promise<VarlockResolvedValue>;
}

export interface VarlockPluginApi {
  name: string;
  version: string;
  icon?: string;
  bundledIcons?: Record<string, string>;
  standardVars?: {
    initDecorator: string;
    params: Record<string, { key: string | string[]; dataType?: string }>;
  };
  readonly debug: (...args: unknown[]) => void;
  readonly cache?: VarlockPluginCache;
  readonly ERRORS: {
    ValidationError: VarlockErrorCtor;
    CoercionError: VarlockErrorCtor;
    SchemaError: VarlockErrorCtor;
    ResolutionError: VarlockErrorCtor;
  };
  registerDataType(def: VarlockDataTypeDef): void;
  registerRootDecorator<T>(def: VarlockRootDecoratorDef<T>): void;
  registerResolverFunction<T>(def: VarlockResolverDef<T>): void;
  registerTelemetryAttributes?: (
    fn: () => Record<string, boolean | number | string | null>,
  ) => void;
}

export interface VarlockPluginLib {
  plugin: VarlockPluginApi;
  resolveCacheTtl?: (
    resolver: { resolve(): Promise<unknown> } | undefined,
  ) => Promise<string | number | undefined>;
  parseTtl?: (ttl: string | number) => number;
}
