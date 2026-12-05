/**
 * Isolated Effect-TS entry point (`@clavis/shared/effect`).
 *
 * Never imported by `@clavis/shared` (`src/index.ts`) so CLI, Chrome Extension,
 * and eager Web Console bundles incur zero `effect` runtime bytes.
 */

export * from './effect/errors';
export * from './effect/services';
export * from './effect/combinators';
