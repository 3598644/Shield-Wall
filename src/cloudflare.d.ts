// Just the parts of Cloudflare's runtime this uses, so there's no need for its full type package.

declare module "cloudflare:workers" {
  export interface DurableObjectState {
    storage: {
      sql: { exec(query: string, ...values: (string | number | null)[]): { toArray(): Record<string, string | number | null>[] } };
      getAlarm(): Promise<number | null>;
      setAlarm(at: number): Promise<void>;
    };
    blockConcurrencyWhile<T>(work: () => Promise<T>): Promise<T>;
  }

  export abstract class DurableObject<Env = unknown> {
    protected ctx: DurableObjectState;
    protected env: Env;
    constructor(ctx: DurableObjectState, env: Env);
  }
}
