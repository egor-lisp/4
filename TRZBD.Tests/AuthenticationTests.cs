using System;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using TRZBD;
using System.Reflection;

namespace TRZBD.Tests
{
    /// <summary>
    /// Unit тесты для системы аутентификации и ролей TRZBD
    /// </summary>
    [TestClass]
    public class AuthenticationTests
    {
        /// <summary>
        /// Очищает состояние перед каждым тестом
        /// </summary>
        [TestInitialize]
        public void TestInitialize()
        {
            ClearCurrentUser();
        }

        /// <summary>
        /// Очищает состояние после каждого теста
        /// </summary>
        [TestCleanup]
        public void TestCleanup()
        {
            ClearCurrentUser();
        }
        /// <summary>
        /// Устанавливает текущего пользователя для тестирования
        /// </summary>
        private void SetCurrentUser(Authentication.UserRole role, int? partnerId = null)
        {
            var userInfo = new Authentication.UserInfo
            {
                UserID = 1,
                Username = "testuser",
                FullName = "Test User",
                Role = role,
                RoleName = Authentication.GetRoleDisplayName(role),
                PartnerID = partnerId,
                LoginTime = DateTime.Now
            };

            // Используем публичный метод для тестирования
            Authentication.SetCurrentUserForTesting(userInfo);
        }

        /// <summary>
        /// Очищает текущего пользователя после теста
        /// </summary>
        private void ClearCurrentUser()
        {
            Authentication.ClearCurrentUserForTesting();
        }
        /// <summary>
        /// Тест-кейс P1: Проверка корректности определения роли администратора
        /// Проверяет, что роль администратора имеет все права доступа
        /// </summary>
        [TestMethod]
        public void P1_AdminRoleHasAllPermissions()
        {
            try
            {
                // Arrange - Подготовка тестовых данных
                SetCurrentUser(Authentication.UserRole.Admin);
                
                // Проверяем, что пользователь установлен
                var currentUser = Authentication.CurrentUser;
                Assert.IsNotNull(currentUser, "Текущий пользователь должен быть установлен");
                Assert.AreEqual(Authentication.UserRole.Admin, currentUser.Role, "Роль пользователя должна быть Admin");
                
                // Act - Выполнение тестируемых операций
                // Проверяем все основные разрешения для администратора
                bool canViewPartners = Authentication.HasPermission("view_partners");
                bool canAddPartner = Authentication.HasPermission("add_partner");
                bool canEditPartner = Authentication.HasPermission("edit_partner");
                bool canDeletePartner = Authentication.HasPermission("delete_partner");
                bool canViewSales = Authentication.HasPermission("view_sales");
                bool canAddSale = Authentication.HasPermission("add_sale");
                bool canEditSale = Authentication.HasPermission("edit_sale");
                bool canViewProducts = Authentication.HasPermission("view_products");
                bool canViewReports = Authentication.HasPermission("view_reports");
                bool canViewMaterialsCalculator = Authentication.HasPermission("view_materials_calculator");
                bool canViewOwnData = Authentication.HasPermission("view_own_data");
                bool canViewOwnOrders = Authentication.HasPermission("view_own_orders");
                bool canViewOwnSales = Authentication.HasPermission("view_own_sales");
                bool canViewOrders = Authentication.HasPermission("view_orders");
                bool canViewMaterials = Authentication.HasPermission("view_materials");
                bool canViewSupplierOrders = Authentication.HasPermission("view_supplier_orders");
                
                // Assert - Проверка результатов
                // Администратор должен иметь все права
                Assert.IsTrue(canViewPartners, "Администратор должен иметь право просмотра партнеров");
                Assert.IsTrue(canAddPartner, "Администратор должен иметь право добавления партнеров");
                Assert.IsTrue(canEditPartner, "Администратор должен иметь право редактирования партнеров");
                Assert.IsTrue(canDeletePartner, "Администратор должен иметь право удаления партнеров");
                Assert.IsTrue(canViewSales, "Администратор должен иметь право просмотра продаж");
                Assert.IsTrue(canAddSale, "Администратор должен иметь право добавления продаж");
                Assert.IsTrue(canEditSale, "Администратор должен иметь право редактирования продаж");
                Assert.IsTrue(canViewProducts, "Администратор должен иметь право просмотра продукции");
                Assert.IsTrue(canViewReports, "Администратор должен иметь право просмотра отчетов");
                Assert.IsTrue(canViewMaterialsCalculator, "Администратор должен иметь право доступа к калькулятору материалов");
                Assert.IsTrue(canViewOwnData, "Администратор должен иметь право просмотра собственных данных");
                Assert.IsTrue(canViewOwnOrders, "Администратор должен иметь право просмотра собственных заказов");
                Assert.IsTrue(canViewOwnSales, "Администратор должен иметь право просмотра собственных продаж");
                Assert.IsTrue(canViewOrders, "Администратор должен иметь право просмотра заказов");
                Assert.IsTrue(canViewMaterials, "Администратор должен иметь право просмотра материалов");
                Assert.IsTrue(canViewSupplierOrders, "Администратор должен иметь право просмотра заказов поставщиков");
            }
            finally
            {
                // Очищаем состояние после теста
                ClearCurrentUser();
            }
        }

        /// <summary>
        /// Тест-кейс P2: Проверка ограниченных прав роли партнера
        /// Проверяет, что партнер имеет доступ только к своим данным
        /// </summary>
        [TestMethod]
        public void P2_PartnerRoleHasLimitedPermissions()
        {
            try
            {
                // Arrange - Подготовка тестовых данных
                SetCurrentUser(Authentication.UserRole.Partner, partnerId: 1);
                
                // Act - Выполнение тестируемых операций
                // Проверяем разрешения для партнера
                bool canViewOwnData = Authentication.HasPermission("view_own_data");
                bool canViewOwnOrders = Authentication.HasPermission("view_own_orders");
                bool canViewOwnSales = Authentication.HasPermission("view_own_sales");
                
                // Проверяем, что партнер НЕ имеет административных прав
                bool canAddPartner = Authentication.HasPermission("add_partner");
                bool canEditPartner = Authentication.HasPermission("edit_partner");
                bool canDeletePartner = Authentication.HasPermission("delete_partner");
                bool canViewSales = Authentication.HasPermission("view_sales");
                bool canAddSale = Authentication.HasPermission("add_sale");
                bool canEditSale = Authentication.HasPermission("edit_sale");
                bool canViewProducts = Authentication.HasPermission("view_products");
                bool canViewReports = Authentication.HasPermission("view_reports");
                bool canViewMaterialsCalculator = Authentication.HasPermission("view_materials_calculator");
                bool canViewOrders = Authentication.HasPermission("view_orders");
                bool canViewMaterials = Authentication.HasPermission("view_materials");
                bool canViewSupplierOrders = Authentication.HasPermission("view_supplier_orders");
                
                // Assert - Проверка результатов
                // Партнер должен иметь доступ только к своим данным
                Assert.IsTrue(canViewOwnData, "Партнер должен иметь право просмотра собственных данных");
                Assert.IsTrue(canViewOwnOrders, "Партнер должен иметь право просмотра собственных заказов");
                Assert.IsTrue(canViewOwnSales, "Партнер должен иметь право просмотра собственных продаж");
                
                // Партнер НЕ должен иметь административных прав
                Assert.IsFalse(canAddPartner, "Партнер НЕ должен иметь право добавления партнеров");
                Assert.IsFalse(canEditPartner, "Партнер НЕ должен иметь право редактирования партнеров");
                Assert.IsFalse(canDeletePartner, "Партнер НЕ должен иметь право удаления партнеров");
                Assert.IsFalse(canViewSales, "Партнер НЕ должен иметь право просмотра всех продаж");
                Assert.IsFalse(canAddSale, "Партнер НЕ должен иметь право добавления продаж");
                Assert.IsFalse(canEditSale, "Партнер НЕ должен иметь право редактирования продаж");
                Assert.IsFalse(canViewProducts, "Партнер НЕ должен иметь право просмотра продукции");
                Assert.IsFalse(canViewReports, "Партнер НЕ должен иметь право просмотра отчетов");
                Assert.IsFalse(canViewMaterialsCalculator, "Партнер НЕ должен иметь право доступа к калькулятору материалов");
                Assert.IsFalse(canViewOrders, "Партнер НЕ должен иметь право просмотра заказов");
                Assert.IsFalse(canViewMaterials, "Партнер НЕ должен иметь право просмотра материалов");
                Assert.IsFalse(canViewSupplierOrders, "Партнер НЕ должен иметь право просмотра заказов поставщиков");
            }
            finally
            {
                // Очищаем состояние после теста
                ClearCurrentUser();
            }
        }

        /// <summary>
        /// Тест-кейс P3: Проверка корректности отображения названий ролей
        /// Проверяет, что все роли имеют правильные русские названия
        /// </summary>
        [TestMethod]
        public void P3_RoleDisplayNamesAreCorrect()
        {
            // Arrange - Подготовка тестовых данных
            var adminRole = Authentication.UserRole.Admin;
            var managerRole = Authentication.UserRole.Manager;
            var supplierRole = Authentication.UserRole.Supplier;
            var partnerRole = Authentication.UserRole.Partner;
            
            // Act - Выполнение тестируемых операций
            string adminDisplayName = Authentication.GetRoleDisplayName(adminRole);
            string managerDisplayName = Authentication.GetRoleDisplayName(managerRole);
            string supplierDisplayName = Authentication.GetRoleDisplayName(supplierRole);
            string partnerDisplayName = Authentication.GetRoleDisplayName(partnerRole);
            
            // Assert - Проверка результатов
            Assert.AreEqual("Администратор", adminDisplayName, "Название роли администратора должно быть 'Администратор'");
            Assert.AreEqual("Менеджер", managerDisplayName, "Название роли менеджера должно быть 'Менеджер'");
            Assert.AreEqual("Поставщик", supplierDisplayName, "Название роли поставщика должно быть 'Поставщик'");
            Assert.AreEqual("Партнер", partnerDisplayName, "Название роли партнера должно быть 'Партнер'");
        }

        // ==================== НЕГАТИВНЫЕ ТЕСТЫ ====================

        /// <summary>
        /// Тест-кейс N1: Проверка обработки неавторизованного пользователя
        /// Проверяет, что неавторизованный пользователь не имеет доступа к разрешениям
        /// </summary>
        [TestMethod]
        public void N1_UnauthorizedUserHasNoPermissions()
        {
            try
            {
                // Arrange - Подготовка тестовых данных
                // Убеждаемся, что пользователь не авторизован
                ClearCurrentUser();
                
                // Act - Выполнение тестируемых операций
                // Проверяем, что неавторизованный пользователь не имеет доступа
                bool canViewPartners = Authentication.HasPermission("view_partners");
                bool canAddPartner = Authentication.HasPermission("add_partner");
                bool canEditPartner = Authentication.HasPermission("edit_partner");
                bool canDeletePartner = Authentication.HasPermission("delete_partner");
                bool canViewSales = Authentication.HasPermission("view_sales");
                bool canAddSale = Authentication.HasPermission("add_sale");
                bool canEditSale = Authentication.HasPermission("edit_sale");
                bool canViewProducts = Authentication.HasPermission("view_products");
                bool canViewReports = Authentication.HasPermission("view_reports");
                bool canViewMaterialsCalculator = Authentication.HasPermission("view_materials_calculator");
                bool canViewOwnData = Authentication.HasPermission("view_own_data");
                bool canViewOwnOrders = Authentication.HasPermission("view_own_orders");
                bool canViewOwnSales = Authentication.HasPermission("view_own_sales");
                bool canViewOrders = Authentication.HasPermission("view_orders");
                bool canViewMaterials = Authentication.HasPermission("view_materials");
                bool canViewSupplierOrders = Authentication.HasPermission("view_supplier_orders");
                
                // Assert - Проверка результатов
                // Неавторизованный пользователь НЕ должен иметь никаких прав
                Assert.IsFalse(canViewPartners, "Неавторизованный пользователь НЕ должен иметь право просмотра партнеров");
                Assert.IsFalse(canAddPartner, "Неавторизованный пользователь НЕ должен иметь право добавления партнеров");
                Assert.IsFalse(canEditPartner, "Неавторизованный пользователь НЕ должен иметь право редактирования партнеров");
                Assert.IsFalse(canDeletePartner, "Неавторизованный пользователь НЕ должен иметь право удаления партнеров");
                Assert.IsFalse(canViewSales, "Неавторизованный пользователь НЕ должен иметь право просмотра продаж");
                Assert.IsFalse(canAddSale, "Неавторизованный пользователь НЕ должен иметь право добавления продаж");
                Assert.IsFalse(canEditSale, "Неавторизованный пользователь НЕ должен иметь право редактирования продаж");
                Assert.IsFalse(canViewProducts, "Неавторизованный пользователь НЕ должен иметь право просмотра продукции");
                Assert.IsFalse(canViewReports, "Неавторизованный пользователь НЕ должен иметь право просмотра отчетов");
                Assert.IsFalse(canViewMaterialsCalculator, "Неавторизованный пользователь НЕ должен иметь право доступа к калькулятору материалов");
                Assert.IsFalse(canViewOwnData, "Неавторизованный пользователь НЕ должен иметь право просмотра собственных данных");
                Assert.IsFalse(canViewOwnOrders, "Неавторизованный пользователь НЕ должен иметь право просмотра собственных заказов");
                Assert.IsFalse(canViewOwnSales, "Неавторизованный пользователь НЕ должен иметь право просмотра собственных продаж");
                Assert.IsFalse(canViewOrders, "Неавторизованный пользователь НЕ должен иметь право просмотра заказов");
                Assert.IsFalse(canViewMaterials, "Неавторизованный пользователь НЕ должен иметь право просмотра материалов");
                Assert.IsFalse(canViewSupplierOrders, "Неавторизованный пользователь НЕ должен иметь право просмотра заказов поставщиков");
            }
            finally
            {
                // Очищаем состояние после теста
                ClearCurrentUser();
            }
        }

        /// <summary>
        /// Тест-кейс N2: Проверка обработки некорректных разрешений
        /// Проверяет, что некорректные разрешения возвращают false даже для администратора
        /// </summary>
        [TestMethod]
        public void N2_InvalidPermissionsReturnFalse()
        {
            try
            {
                // Arrange - Подготовка тестовых данных
                SetCurrentUser(Authentication.UserRole.Admin);
                
                // Act - Выполнение тестируемых операций
                // Проверяем некорректные разрешения
                bool invalidPermission1 = Authentication.HasPermission("invalid_permission");
                bool invalidPermission2 = Authentication.HasPermission("");
                bool invalidPermission3 = Authentication.HasPermission(null);
                bool invalidPermission4 = Authentication.HasPermission("admin_only");
                bool invalidPermission5 = Authentication.HasPermission("super_user");
                bool invalidPermission6 = Authentication.HasPermission("delete_everything");
                bool invalidPermission7 = Authentication.HasPermission("view_all_data");
                bool invalidPermission8 = Authentication.HasPermission("system_admin");
                
                // Assert - Проверка результатов
                // Некорректные разрешения должны возвращать false даже для администратора
                Assert.IsFalse(invalidPermission1, "Некорректное разрешение 'invalid_permission' должно возвращать false даже для администратора");
                Assert.IsFalse(invalidPermission2, "Пустое разрешение должно возвращать false даже для администратора");
                Assert.IsFalse(invalidPermission3, "Null разрешение должно возвращать false даже для администратора");
                Assert.IsFalse(invalidPermission4, "Некорректное разрешение 'admin_only' должно возвращать false даже для администратора");
                Assert.IsFalse(invalidPermission5, "Некорректное разрешение 'super_user' должно возвращать false даже для администратора");
                Assert.IsFalse(invalidPermission6, "Некорректное разрешение 'delete_everything' должно возвращать false даже для администратора");
                Assert.IsFalse(invalidPermission7, "Некорректное разрешение 'view_all_data' должно возвращать false даже для администратора");
                Assert.IsFalse(invalidPermission8, "Некорректное разрешение 'system_admin' должно возвращать false даже для администратора");
            }
            finally
            {
                // Очищаем состояние после теста
                ClearCurrentUser();
            }
        }

        /// <summary>
        /// Тест-кейс N3: Проверка обработки некорректных ролей
        /// Проверяет, что некорректные роли возвращают "Неизвестная роль"
        /// </summary>
        [TestMethod]
        public void N3_InvalidRolesReturnUnknownRole()
        {
            try
            {
                // Arrange - Подготовка тестовых данных
                // Создаем пользователя с некорректной ролью
                var userInfo = new Authentication.UserInfo
                {
                    UserID = 1,
                    Username = "testuser",
                    FullName = "Test User",
                    Role = (Authentication.UserRole)999, // Некорректная роль
                    RoleName = "Invalid Role",
                    PartnerID = null,
                    LoginTime = DateTime.Now
                };
                
                // Act - Выполнение тестируемых операций
                Authentication.SetCurrentUserForTesting(userInfo);
                
                // Проверяем, что некорректная роль не дает доступа
                bool canViewPartners = Authentication.HasPermission("view_partners");
                bool canAddPartner = Authentication.HasPermission("add_partner");
                bool canViewSales = Authentication.HasPermission("view_sales");
                bool canViewOwnData = Authentication.HasPermission("view_own_data");
                
                // Проверяем отображение названия роли
                string roleDisplayName = Authentication.GetRoleDisplayName((Authentication.UserRole)999);
                
                // Assert - Проверка результатов
                // Некорректная роль НЕ должна давать доступ
                Assert.IsFalse(canViewPartners, "Некорректная роль НЕ должна давать право просмотра партнеров");
                Assert.IsFalse(canAddPartner, "Некорректная роль НЕ должна давать право добавления партнеров");
                Assert.IsFalse(canViewSales, "Некорректная роль НЕ должна давать право просмотра продаж");
                Assert.IsFalse(canViewOwnData, "Некорректная роль НЕ должна давать право просмотра собственных данных");
                
                // Некорректная роль должна возвращать "Неизвестная роль"
                Assert.AreEqual("Неизвестная роль", roleDisplayName, "Некорректная роль должна возвращать 'Неизвестная роль'");
            }
            finally
            {
                // Очищаем состояние после теста
                ClearCurrentUser();
            }
        }
    }
}
