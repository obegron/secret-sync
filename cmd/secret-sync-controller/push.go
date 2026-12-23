package main

import "context"

func (c *controller) runPush(ctx context.Context) {
	c.runKubernetesSecretSync(ctx, c.localClient, namespaceOrAll(c.cfg.sourceNamespace), c.pushSync())
}

func (c *controller) pushSync() sourceSync {
	return sourceSync{
		mode:         modePush,
		reconcile:    c.reconcile,
		targets:      resolvePushTargets,
		handleDelete: c.handleDelete,
		targetClient: c.hostClient,
	}
}
