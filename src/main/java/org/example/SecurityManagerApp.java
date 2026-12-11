package org.example;

import java.io.IOException;
import java.nio.file.*;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Scanner;

public class SecurityManagerApp {

    private static final Path TRAFFIC_LOG = Paths.get(System.getProperty("user.home"), "modbus_traffic.log");
    private static final Path INCIDENTS_LOG = Paths.get(System.getProperty("user.home"), "incidents.log");
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        System.out.println("=== «LICSTER» (Модуль защиты) ===");

        while (true) {
            System.out.println("\nВыберите действие:");
            System.out.println("1. Запустить мониторинг трафика Modbus TCP (IDS)");
            System.out.println("2. Заблокировать IP-адрес нарушителя (UFW)");
            System.out.println("3. Посмотреть журнал инцидентов");
            System.out.println("0. Выход");
            System.out.print("Ваш выбор: ");

            String choice = scanner.nextLine().trim();

            switch (choice) {
                case "1" -> startMonitoring();
                case "2" -> blockIp(scanner);
                case "3" -> showIncidents();
                case "0" -> {
                    System.out.println("Работа комплекса завершена.");
                    return;
                }
                default -> System.out.println("Неизвестная команда. Введите 0, 1, 2 или 3.");
            }
        }
    }

    private static void startMonitoring() {
        System.out.println("[ИНФО] Анализ сетевого трафика из файла: " + TRAFFIC_LOG);
        try {
            if (!Files.exists(TRAFFIC_LOG)) {
                System.out.println("[ОШИБКА] Файл трафика не найден. Сначала запустите перехват tcpdump!");
                return;
            }
            List<String> lines = Files.readAllLines(TRAFFIC_LOG);
            System.out.println("[ИНФО] Проанализировано пакетов Modbus TCP: " + lines.size());

            if (lines.size() > 15) {
                String alert = "[" + LocalDateTime.now().format(TIME_FMT) + "] [ТРЕВОГА] Обнаружена аномальная активность (Modbus Flood)! Пакетов: " + lines.size();
                System.out.println(alert);
                Files.writeString(INCIDENTS_LOG, alert + System.lineSeparator(), StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            } else {
                System.out.println("[ОК] Угроз не обнаружено. Сетевая активность в норме.");
            }
        } catch (IOException e) {
            System.out.println("[ОШИБКА] Не удалось прочитать лог трафика: " + e.getMessage());
        }
    }

    private static void blockIp(Scanner scanner) {
        System.out.print("Введите IP-адрес для блокировки (например, 192.168.1.50): ");
        String ip = scanner.nextLine().trim();
        if (ip.isEmpty()) return;

        try {
            ProcessBuilder pb = new ProcessBuilder("sudo", "ufw", "deny", "from", ip);
            pb.inheritIO();
            Process process = pb.start();
            process.waitFor();

            String logEntry = "[" + LocalDateTime.now().format(TIME_FMT) + "] [ЗАЩИТА] Заблокирован IP-адрес нарушителя: " + ip;
            System.out.println(logEntry);
            Files.writeString(INCIDENTS_LOG, logEntry + System.lineSeparator(), StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (Exception e) {
            System.out.println("[ОШИБКА] Не удалось применить правило UFW: " + e.getMessage());
        }
    }

    private static void showIncidents() {
        System.out.println("\n--- Журнал инцидентов информационной безопасности ---");
        try {
            if (!Files.exists(INCIDENTS_LOG)) {
                System.out.println("Журнал пуст.");
                return;
            }
            System.out.println(Files.readString(INCIDENTS_LOG));
        } catch (IOException e) {
            System.out.println("[ОШИБКА] Не удалось открыть журнал: " + e.getMessage());
        }
    }
}
