package main

import "context"

func (c *controller) runPush(ctx context.Context) {
	c.runKubernetesSecretSync(
		ctx,
		c.localClient,
		namespaceOrAll(c.cfg.sourceNamespace),
		"push-secrets",
		modePush,
		c.reconcile,
		c.handleDelete,
	)
}
