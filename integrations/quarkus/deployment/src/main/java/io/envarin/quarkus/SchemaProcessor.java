package io.envarin.quarkus;

import java.io.IOException;
import java.nio.file.Files;

import io.quarkus.deployment.IsProduction;
import io.quarkus.deployment.annotations.BuildStep;
import io.quarkus.deployment.builditem.ApplicationIndexBuildItem;
import io.quarkus.deployment.builditem.GeneratedFileSystemResourceBuildItem;
import io.quarkus.deployment.pkg.builditem.CurateOutcomeBuildItem;
import io.quarkus.deployment.pkg.builditem.OutputTargetBuildItem;

class SchemaProcessor {
    private static final String OUTPUT = "envarin-schema.json";

    @BuildStep(onlyIf = IsProduction.class)
    GeneratedFileSystemResourceBuildItem generate(ApplicationIndexBuildItem application,
            CurateOutcomeBuildItem project, OutputTargetBuildItem target) throws IOException {
        // An incremental build that needs manual review must not leave the previous contract in place.
        Files.deleteIfExists(target.getOutputDirectory().resolve(OUTPUT));
        String artifact = project.getApplicationModel().getAppArtifact().getArtifactId();
        byte[] contract = new SchemaGenerator(application.getIndex()).generate(artifact);
        return new GeneratedFileSystemResourceBuildItem(OUTPUT, contract);
    }
}
