package main

import "context"

func (c *controller) runPull(ctx context.Context) {
	c.runKubernetesSecretSync(
		ctx,
		c.hostClient,
		c.cfg.sourceNamespace,
		"pull-secrets",
		modePull,
		c.reconcilePull,
		c.handleDeletePull,
	)
}
