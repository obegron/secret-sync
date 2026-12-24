package main

import "context"

func (c *controller) runPull(ctx context.Context) {
	c.runKubernetesSecretSync(ctx, c.hostClient, c.cfg.sourceNamespace, c.pullSync())
}

func (c *controller) pullSync() sourceSync {
	return sourceSync{
		mode:         modePull,
		reconcile:    c.reconcilePull,
		targets:      c.resolvePullTargets,
		handleDelete: c.handleDeletePull,
		targetClient: c.localClient,
	}
}
