import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { INTERACTIONS_MAX_BODY_BYTES } from "../../lib/constants";
import type { Env } from "../../lib/env";
import type { Interaction } from "./schema";
import { handleInteraction, requireVerifiedInteraction } from "./service";

const interactions = new Hono<{
  Bindings: Env;
  Variables: { interaction: Interaction };
}>().post(
  "/",
  bodyLimit({
    maxSize: INTERACTIONS_MAX_BODY_BYTES,
    onError: (c) => c.text("payload too large", 413),
  }),
  requireVerifiedInteraction,
  (c) => handleInteraction(c, c.get("interaction"))
);

export default interactions;
export type InteractionsAppType = typeof interactions;
