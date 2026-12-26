import jetbrains.buildServer.configs.kotlin.*
import jetbrains.buildServer.configs.kotlin.buildSteps.script
import jetbrains.buildServer.configs.kotlin.triggers.vcs

version = "2026.03"

project {
    buildType(ErseniScan)
}

object ErseniScan : BuildType({
    name = "erseni scan"

    vcs {
        root(DslContext.settingsRoot)
    }

    params {
        password("env.ERSENI_SCAN_TOKEN", "credentialsJSON:<token-id>")
    }

    steps {
        script {
            name = "erseni scan"
            scriptContent = "npx --yes @erseni/scan@0.1.2 ci --url https://example.com/ --baseline previous --on-missing-baseline warn --severity high"
            dockerImage = "node:24-alpine"
        }
    }

    triggers {
        vcs {}
    }
})
