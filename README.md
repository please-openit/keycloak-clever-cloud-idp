# Clever-cloud Identity Provider

*By please-open.it*

## Create an oauth consumer

### Using Web Console

Go to "+ Create..." then choose "an oAuth consumer"

![](2022-09-17-15-47-04.png)

Then, add your informations about your Keycloak server : 

![](2022-09-17-15-49-03.png)

You can give only "Access my personal information"

![](2022-09-17-15-50-22.png)

Afterthat, you have a key and a secret, you are done.

## Install in Keycloak

```bash
mvn clean install -Drevision=26.8.4 -Djava.version=21
```

Both variables are required:

- `revision`: the Keycloak version to build against, also used as the version of the generated JAR. It must match the version of your Keycloak server.
- `java.version`: the target Java version.

Keep the `clean` goal: when only `revision` changes, Maven does not recompile the sources, so an incompatibility with the new Keycloak version would only show up at runtime.

Copy the generated JAR from the `deployments/` directory to the `providers/` directory of Keycloak. Restart Keycloak.

## Tests

```bash
mvn clean test -Drevision=26.8.4 -Djava.version=21
```

The tests also run during the build. They check the OAuth 1.0a signature and exchanges against a local HTTP server, the profile given to Keycloak, and the token exchange. They also check that the classes implement the API of the Keycloak version given by `revision`.
