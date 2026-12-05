using System;
using System.Security.Permissions;
using System.ServiceModel;
using System.ServiceModel.Web;
using System.Threading;
using Microsoft.AspNetCore.Authorization;
using System.Web.Http;

namespace QueryTest
{
    [ServiceContract]
    public class ItemService
    {
        private static void Store(int id) { Console.WriteLine(id); }

        [OperationContract]
        [WebInvoke(Method = "GET")]
        public void UpdateItem(int itemId) { Store(itemId); } // $ Alert

        [OperationContract]
        public void RemoveItem(int item_id) { Store(item_id); } // $ Alert

        [OperationContract]
        [HttpDelete]
        public void PurgeItem(int id) { Store(id); } // $ Alert

        [OperationContract]
        [AllowAnonymous]
        public void UpdateAnonymous(int id) { Store(id); } // $ Alert

        [OperationContract]
        public void ChangeNoId(string name) { Console.WriteLine(name); }

        [OperationContract]
        public int GetItem(int id) { return id; }

        [OperationContract]
        public void DeleteEmpty(int id) { }

        public void DeleteInternal(int id) { Store(id); }

        [OperationContract]
        public void SaveItem(int idx)
        {
            if (ServiceSecurityContext.Current.PrimaryIdentity.Name != "owner")
                throw new UnauthorizedAccessException();
            Store(idx);
        }

        [OperationContract]
        public void CancelItem(int id)
        {
            if (!Thread.CurrentPrincipal.IsInRole("Operator"))
                throw new UnauthorizedAccessException();
            Store(id);
        }

        [OperationContract]
        public void EditItem(int id)
        {
            CheckAccess();
            Store(id);
        }

        private static void CheckAccess()
        {
            if (!Thread.CurrentPrincipal.Identity.IsAuthenticated)
                throw new UnauthorizedAccessException();
        }

        [OperationContract]
        public void ModifyItem(int id)
        {
            Func<bool> allowed = () => Thread.CurrentPrincipal.IsInRole("Operator");
            if (!allowed())
                throw new UnauthorizedAccessException();
            Store(id);
        }

        [OperationContract]
        [PrincipalPermission(SecurityAction.Demand, Role = "Operator")]
        public void DeleteRestricted(int id) { Store(id); }

        [OperationContract]
        [Authorize]
        public void UpdateAuthenticated(int id) { Store(id); } // $ Alert
    }

    [ServiceContract]
    public interface IItemOperations
    {
        [OperationContract]
        void RemoveShared(int id);

        [OperationContract]
        [PrincipalPermission(SecurityAction.Demand, Role = "Operator")]
        void UpdateShared(int id);

        [OperationContract]
        void DeleteShared(int id);

        [OperationContract]
        void SaveExplicit(int id);
    }

    public class ItemOperations : IItemOperations
    {
        public void RemoveShared(int id) { Console.WriteLine(id); } // $ Alert

        public void UpdateShared(int id) { Console.WriteLine(id); } // $ Alert

        [PrincipalPermission(SecurityAction.Demand, Role = "Operator")]
        public void DeleteShared(int id) { Console.WriteLine(id); }

        void IItemOperations.SaveExplicit(int id) { Console.WriteLine(id); } // $ Alert
    }

    [PrincipalPermission(SecurityAction.Demand, Role = "Operator")]
    public abstract class RestrictedBase { }

    [ServiceContract]
    public class RestrictedService : RestrictedBase
    {
        [OperationContract]
        public void UpdateRestricted(int id) { Console.WriteLine(id); } // $ Alert
    }

    public class NotAServiceContract
    {
        [OperationContract]
        public void UpdateLocal(int id) { Console.WriteLine(id); }
    }
}
