import Module, { createRequire } from "node:module";
import { defineConfig, globalIgnores } from "eslint/config";

// Root monorepo uses TypeScript 7.1.2 (native tsgo, whose JS entrypoint exports only `{ version }`),
// while hoisted `ts-api-utils` requires TS 5.x Compiler API (`TypeFlags`) during ESLint parsing.
// Scope `typescript` resolution inside ESLint to this workspace's TypeScript 5.9 devDependency.
const localRequire = createRequire(import.meta.url);
const localTypescriptPath = localRequire.resolve("typescript");
const origResolveFilename = Module._resolveFilename;
Module._resolveFilename = function resolveWorkspaceTypescript(
  request,
  parent,
  isMain,
  options,
) {
  if (request === "typescript") {
    return localTypescriptPath;
  }
  return origResolveFilename.call(this, request, parent, isMain, options);
};

const { default: nextVitals } = await import("eslint-config-next/core-web-vitals");
const { default: nextTs } = await import("eslint-config-next/typescript");

const eslintConfig = defineConfig([
  ...nextVitals,
  ...nextTs,
  globalIgnores([".next/**", "out/**", "build/**", "next-env.d.ts"]),
]);

export default eslintConfig;
