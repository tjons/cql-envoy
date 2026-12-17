# Java-driver (4.x) workload image, run on the test bed network by
# scripts/capture-all.sh:
#   docker build -t cqltb-workload-java workloads/java
#   docker run --rm --network cqltb --ip 172.30.42.22 cqltb-workload-java --proto 5
FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /src
COPY pom.xml .
RUN mvn -q -B dependency:go-offline
COPY src ./src
RUN mvn -q -B -o package

FROM eclipse-temurin:17-jre
COPY --from=build /src/target/java-workload.jar /app/java-workload.jar
ENTRYPOINT ["java", "-XX:+UseSerialGC", "-Xmx256m", "-jar", "/app/java-workload.jar"]
