# KrakenD oauth2 client credentials

An HTTP client for KrakenD and the [Lura Project](https://luraproject.org/) that supports the OAuth2 client credentials grant. See the [documentation](https://www.krakend.io/docs/authorization/client-credentials/).

## How to use it?

This package exposes single factory capable to create a instances of the `proxy.HTTPClientFactory` interface embedding a http client supporting the oauth2 client credentials workflow

	import 	(
		"context"
		"net/http"
		"github.com/luraproject/lura/v3/config"
		"github.com/luraproject/lura/v3/proxy"
		"github.com/krakend/krakend-oauth2-clientcredentials/v3"
	)

	requestExecutorFactory := func(cfg *config.Backend) proxy.HTTPRequestExecutor {
		clientFactory := oauth2client.NewHTTPClient(cfg)
		return func(ctx context.Context, req *http.Request) (*http.Response, error) {
			return clientFactory(ctx).Do(req.WithContext(ctx))
		}
	}

You can create your own `proxy.HTTPRequestExecutor` and inject it into your `BackendFactory`
