pipeline {

    agent any

    options {
        timestamps()
        disableConcurrentBuilds()
    }


    environment {
        SERVICE_ID = 'quarkus_oauth_api'
        SERVICE_NAME = 'Quarkus OAuth API'
        SERVICE_DESCRIPTION = 'Quarkus OAuth API'

        DEPLOY_DIR = 'D:\\microservices\\quarkus-oauth-api'
        PORT = '5055'

        // El proyecto Quarkus esta compilado para Java 17
        JAVA_HOME = 'D:\\java\\jdk-17.0.5+8'
        PATH = "${JAVA_HOME}\\bin;${env.PATH}"
        VAULT_PATH = '/v1/secret/data/global'
    }


    stages {

        stage('Checkout') {
            steps {
                checkout scm
            }
        }

        stage('Environment') {
            steps {
                bat '''
                    @echo off

                    echo ============================
                    echo ===== Environment =========
                    echo ============================

                    echo.
                    echo ===== JAVA =====
                    echo JAVA_HOME=%JAVA_HOME%
                    where java
                    java -version

                    if errorlevel 1 (
                        echo ERROR: Java not found
                        exit /b 1
                    )

                    echo.
                    echo ===== JAVA 17 EXPLICIT =====
                    "%JAVA_HOME%\\bin\\java.exe" -version

                    if errorlevel 1 (
                        echo ERROR: Java 17 not found in JAVA_HOME
                        exit /b 1
                    )

                    echo.
                    echo ===== GIT =====
                    where git
                    git --version

                    if errorlevel 1 (
                        echo ERROR: Git not found
                        exit /b 1
                    )

                    echo.
                    echo ===== PROJECT =====

                    if not exist build.gradle (
                        if not exist build.gradle.kts (
                            echo ERROR: build.gradle or build.gradle.kts not found
                            exit /b 1
                        )
                    )

                    if not exist gradlew.bat (
                        echo ERROR: gradlew.bat not found
                        exit /b 1
                    )
                '''
            }
        }

        stage('Gradle Version') {
            steps {
                bat '''
                    @echo off

                    echo ============================
                    echo ===== Gradle ===============
                    echo ============================

                    echo Java used by Jenkins:
                    "%JAVA_HOME%\\bin\\java.exe" -version

                    echo.
                    echo Gradle version:
                    call gradlew.bat --version

                    if errorlevel 1 (
                        echo ERROR: Gradle wrapper failed
                        exit /b 1
                    )
                '''
            }
        }

        stage('Deployment Prerequisites') {
            steps {
                powershell '''
                    $ErrorActionPreference = "Stop"

                    if (-not (Test-Path "$env:WORKSPACE\\src\\main\\resources\\application.properties.example")) {
                        throw "Quarkus application.properties.example was not found."
                    }

                    if (-not $env:PYTHON_HOME -or -not $env:SERVICE_MANAGER) {
                        throw "PYTHON_HOME or SERVICE_MANAGER is not configured."
                    }

                    Write-Host "Deployment prerequisites are valid."
                '''
            }
        }

        stage('Configure Application') {
            steps {
                powershell '''
                    $template = "$env:WORKSPACE\\src\\main\\resources\\application.properties.example"
                    $output = "$env:WORKSPACE\\src\\main\\resources\\application.properties"

                    if (-not (Test-Path $template)) {
                        throw "Template not found: $template"
                    }

                    Set-Content -Path $output -Value (Get-Content $template -Raw) -Encoding UTF8
                    Write-Host "application.properties generated."
                '''
            }
        }

        stage('Build') {
            steps {
                bat '''
                    @echo off

                    echo ============================
                    echo ===== Quarkus Build ========
                    echo ============================

                    call gradlew.bat clean build -x test

                    if errorlevel 1 (
                        echo ERROR: Quarkus build failed
                        exit /b 1
                    )
                '''
            }
        }

        stage('Verify Build') {
            steps {
                bat '''
                    @echo off

                    echo ============================
                    echo ===== Verify Build =========
                    echo ============================

                    if not exist "build\\quarkus-app\\quarkus-run.jar" (
                        echo ERROR: quarkus-run.jar not found
                        exit /b 1
                    )

                    if not exist "build\\quarkus-app\\lib" (
                        echo ERROR: Quarkus lib directory not found
                        exit /b 1
                    )

                    if not exist "build\\quarkus-app\\app" (
                        echo ERROR: Quarkus app directory not found
                        exit /b 1
                    )

                    if not exist "build\\quarkus-app\\quarkus" (
                        echo ERROR: Quarkus directory not found
                        exit /b 1
                    )

                    echo Quarkus distribution OK
                    dir "build\\quarkus-app"
                '''
            }
        }

        stage('Deploy and Configure Service') {
            steps {
                withCredentials([
                    string(credentialsId: 'VAULT_TOKEN', variable: 'VAULT_TOKEN')
                ]) {
                    powershell '''
                        $ErrorActionPreference = "Stop"

                        if (-not $env:VAULT_ADDR -or -not $env:VAULT_TOKEN) {
                            throw "VAULT_ADDR or VAULT_TOKEN is not configured."
                        }

                        $vaultAddress = $env:VAULT_ADDR.TrimEnd([char]'/')
                        $headers = @{ "X-Vault-Token" = $env:VAULT_TOKEN }

                        $globalResponse = Invoke-RestMethod `
                            -Method GET `
                            -Uri "$vaultAddress$env:VAULT_PATH" `
                            -Headers $headers `
                            -TimeoutSec 15
                        $mysqlResponse = Invoke-RestMethod `
                            -Method GET `
                            -Uri "$vaultAddress/v1/secret/data/MYSQL_DS" `
                            -Headers $headers `
                            -TimeoutSec 15

                        $globalConfig = $globalResponse.data.data
                        $mysqlConfig = $mysqlResponse.data.data
                        $jwtPublicKeyLocation = [string]$globalConfig.JWT_PUBLIC_KEY_LOCATION
                        $jwtPrivateKeyLocation = [string]$globalConfig.JWT_PRIVATE_KEY_LOCATION

                        if (-not $jwtPublicKeyLocation) {
                            throw "JWT_PUBLIC_KEY_LOCATION is missing from Vault global configuration."
                        }
                        if (-not $jwtPrivateKeyLocation) {
                            throw "JWT_PRIVATE_KEY_LOCATION is missing from Vault global configuration."
                        }

                        $mysqlUrl = [string]$mysqlConfig.URL
                        $mysqlUsername = [string]$mysqlConfig.USERNAME
                        $mysqlPassword = [string]$mysqlConfig.PASSWORD
                        if (-not $mysqlUrl -or -not $mysqlUsername -or -not $mysqlPassword) {
                            throw "Vault MYSQL_DS must provide URL, USERNAME, and PASSWORD."
                        }

                        $source = "$env:WORKSPACE\\build\\quarkus-app"
                        $destination = $env:DEPLOY_DIR
                        $pythonExe = "$env:PYTHON_HOME\\python.exe"
                        $javaExe = "$env:JAVA_HOME\\bin\\java.exe"

                        foreach ($requiredPath in @($source, $env:SERVICE_MANAGER, $pythonExe, $javaExe)) {
                            if (-not (Test-Path $requiredPath)) {
                                throw "Required deployment path not found: $requiredPath"
                            }
                        }

                        $services = @(Get-CimInstance Win32_Service | Where-Object {
                            $_.Name -eq $env:SERVICE_ID -or $_.DisplayName -eq $env:SERVICE_NAME
                        })
                        foreach ($service in $services) {
                            $serviceName = $service.Name
                            if ($service.State -ne "Stopped") {
                                & sc.exe stop $serviceName | Out-Null
                                if ($LASTEXITCODE -ne 0) {
                                    throw "Could not stop service $serviceName."
                                }

                                $deadline = (Get-Date).AddSeconds(30)
                                do {
                                    Start-Sleep -Seconds 1
                                    $service = Get-CimInstance Win32_Service |
                                        Where-Object { $_.Name -eq $serviceName }
                                } while ($service -and $service.State -ne "Stopped" -and (Get-Date) -lt $deadline)

                                if ($service -and $service.State -ne "Stopped") {
                                    throw "Timed out waiting for service $serviceName to stop."
                                }
                            }

                            & sc.exe delete $serviceName | Out-Null
                            if ($LASTEXITCODE -ne 0) {
                                throw "Could not remove service $serviceName."
                            }
                        }

                        $deleteDeadline = (Get-Date).AddSeconds(30)
                        do {
                            Start-Sleep -Seconds 1
                            $remainingServices = @(Get-CimInstance Win32_Service | Where-Object {
                                $_.Name -eq $env:SERVICE_ID -or $_.DisplayName -eq $env:SERVICE_NAME
                            })
                        } while ($remainingServices.Count -gt 0 -and (Get-Date) -lt $deleteDeadline)
                        if ($remainingServices.Count -gt 0) {
                            throw "Timed out waiting for the old service registration to be removed."
                        }

                        $portInUse = Get-NetTCPConnection `
                            -LocalPort ([int]$env:PORT) `
                            -State Listen `
                            -ErrorAction SilentlyContinue
                        if ($portInUse) {
                            throw "Port $env:PORT is in use by another process; refusing to terminate it."
                        }

                        if (-not (Test-Path $destination)) {
                            New-Item -ItemType Directory -Path $destination -Force | Out-Null
                        }

                        robocopy $source $destination /MIR
                        $robocopyCode = $LASTEXITCODE
                        if ($robocopyCode -gt 7) {
                            throw "Robocopy failed with exit code $robocopyCode."
                        }

                        $serviceArguments = @(
                            $env:SERVICE_MANAGER,
                            'install',
                            $env:SERVICE_ID,
                            $destination,
                            '--name',
                            $env:SERVICE_NAME,
                            '--description',
                            $env:SERVICE_DESCRIPTION,
                            '--executable',
                            $javaExe,
                            '--args',
                            "-Dquarkus.http.port=$env:PORT -jar quarkus-run.jar"
                        )
                        $serviceEnvironment = @(
                            "QUARKUS_DATASOURCE_DB_KIND=mysql",
                            "QUARKUS_DATASOURCE_JDBC_URL=$mysqlUrl",
                            "QUARKUS_DATASOURCE_USERNAME=$mysqlUsername",
                            "QUARKUS_DATASOURCE_PASSWORD=$mysqlPassword",
                            "MP_JWT_VERIFY_PUBLICKEY_LOCATION=$jwtPublicKeyLocation",
                            "SMALLRYE_JWT_SIGN_KEY_LOCATION=$jwtPrivateKeyLocation",
                            "QUARKUS_SMALLRYE_JWT_SIGN_KEY_LOCATION=$jwtPrivateKeyLocation"
                        )
                        foreach ($entry in $serviceEnvironment) {
                            $serviceArguments += @('--env', $entry)
                        }

                        & $pythonExe @serviceArguments
                        if ($LASTEXITCODE -ne 0) {
                            throw "Windows service configuration failed."
                        }

                        Write-Host "Quarkus OAuth API deployed and configured."
                    '''
                }
            }
        }

        stage('Start Service') {
            steps {
                bat '''
                    @echo off

                    echo ============================
                    echo ===== Start Service ========
                    echo ============================

                    "%PYTHON_HOME%\\python.exe" ^
                        "%SERVICE_MANAGER%" ^
                        start ^
                        "%SERVICE_ID%"

                    if errorlevel 1 (
                        echo ERROR: Could not start Quarkus service
                        exit /b 1
                    )
                '''
            }
        }

        stage('Verify Service') {
            steps {
                powershell '''
                    $ErrorActionPreference = "Stop"
                    $ready = $false

                    for ($attempt = 1; $attempt -le 20; $attempt++) {
                        $service = Get-CimInstance Win32_Service `
                            -Filter "Name='$env:SERVICE_ID'" `
                            -ErrorAction SilentlyContinue
                        $listener = Get-NetTCPConnection `
                            -LocalPort ([int]$env:PORT) `
                            -State Listen `
                            -ErrorAction SilentlyContinue

                        if ($service -and $service.State -eq "Running" -and $listener) {
                            $ready = $true
                            break
                        }

                        Start-Sleep -Seconds 3
                    }

                    if (-not $ready) {
                        throw "Service $env:SERVICE_ID did not start listening on port $env:PORT."
                    }

                    Write-Host "Quarkus OAuth API is running and listening on port $env:PORT."
                '''
            }
        }
    }

    post {

        success {
            echo 'Quarkus OAuth API deployed successfully.'
            echo 'Internal URL: http://127.0.0.1:5055/'
        }

        failure {
            echo 'Quarkus OAuth API deployment FAILED.'
        }
    }
}